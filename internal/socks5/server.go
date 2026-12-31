package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"cs-burp-router/internal/detector"
	"cs-burp-router/internal/forwarder"
	"cs-burp-router/internal/netutil"
	"cs-burp-router/internal/policy"
)

const (
	// DefaultListenAddr 是本地 SOCKS5 服务端默认监听地址。
	DefaultListenAddr = "127.0.0.1:10808"
	// DefaultHandshakeTimeout 是 SOCKS5 握手阶段的默认超时时间。
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultMaxConns 是握手中及转发中连接的总数上限。
	DefaultMaxConns = 1024

	socksVersion5 = 0x05

	authNone         = 0x00
	authUserPass     = 0x02
	authNoAcceptable = 0xFF

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess              = 0x00
	repGeneralFailure       = 0x01
	repNotAllowed           = 0x02
	repNetworkUnreachable   = 0x03
	repHostUnreachable      = 0x04
	repConnectionRefused    = 0x05
	repCmdNotSupported      = 0x07
	repAddrTypeNotSupported = 0x08
)

// RouteAction 表示连接最终执行的路由转发动作。
type RouteAction = policy.RouteAction

const (
	ActionBurp     = policy.ActionBurp
	ActionDirect   = policy.ActionDirect
	ActionRejected = policy.ActionRejected
)

// DecisionEvent 记录单条连接完成协议识别后的路由决策信息。
type DecisionEvent struct {
	Time       time.Time
	ClientAddr string
	TargetHost string
	TargetPort uint16
	TargetAddr string
	Protocol   detector.Protocol
	Action     RouteAction
	Reason     string
	Pinned     bool
	SNI        string
	HTTPHost   string
	TLSVersion string
	WeakTLS    bool
}

// ConnStartEvent 描述连接进入活跃转发（或被规则拒绝）时的初始元数据，用于连接追踪器记录。
type ConnStartEvent struct {
	Time        time.Time
	ClientAddr  string
	ProcessName string `json:"processName,omitempty"`
	PID         uint32 `json:"pid,omitempty"`
	TargetHost  string
	TargetPort  uint16
	TargetAddr  string
	// Protocol 取值：HTTP / TLS/HTTPS / TCP/Unknown / FastPath / Loopback / Pinned
	Protocol string
	// Action 取值：Burp / Direct / Rejected
	Action     RouteAction
	Reason     string
	Pinned     bool
	SNI        string
	HTTPHost   string
	TLSVersion string
	WeakTLS    bool
}

// ConnEndStats 从 Peek 前开始计时，包含协议探测、拨号和隧道握手耗时，字节数仅含应用数据。
type ConnEndStats struct {
	Duration  time.Duration
	BytesUp   int64
	BytesDown int64
	Err       error
}

// LifecycleHooks 定义连接生命周期回调钩子（必须并发安全）。
type LifecycleHooks struct {
	// OnConnStart 在完成路由决策进入 Active 状态时触发，返回追踪记录 ID。
	OnConnStart func(ev ConnStartEvent) uint64
	// OnConnMetaUpdate 在强制进 Burp 后由上行中继协程补写首包元数据。
	OnConnMetaUpdate func(id uint64, meta detector.Result)
	// OnConnEnd 在连接关闭或出错结束时触发；err == nil 表示 Closed，err != nil 表示 Error。
	OnConnEnd func(id uint64, err error)
	// OnConnEndStats 在连接结束时报告统计，可与 OnConnEnd 同时使用。
	OnConnEndStats func(id uint64, stats ConnEndStats)
}

// Config 定义本地 SOCKS5 服务端的配置项。
type Config struct {
	Policy           *policy.Store
	ListenAddr       string
	Detector         *detector.Detector
	Forwarder        *forwarder.Forwarder
	HandshakeTimeout time.Duration
	// MaxConns <= 0 时使用 DefaultMaxConns。
	MaxConns int
	// BypassAll 开启后，除自身监听回环拒绝流量外，所有新连接跳过 Peek 直接走 Direct 直连。
	BypassAll bool
	// BypassAddrs 为额外强制排除（不经过 Burp 代理、直接直连）的本地监听地址列表，例如 Web 面板 127.0.0.1:18080。
	BypassAddrs []string
	// ResolveClient optionally identifies a local SOCKS client for the tracker.
	ResolveClient func(clientAddr, serverAddr string) (uint32, string)
	// AuthenticateClient enables RFC 1929 for trusted ProxyBridge identities.
	AuthenticateClient func(name, password string) bool
	// OnDecision 在每条连接得出路由决策时回调（必须并发安全）。
	OnDecision func(DecisionEvent)
	// Hooks 提供连接建立（Active）与结束（Closed / Error）生命周期事件钩子。
	Hooks LifecycleHooks
	// Logger 为可选日志输出器；为 nil 时不主动打印底层错误。
	Logger *log.Logger
}

// RoutingConfig 是当前生效的路由设置快照。
type RoutingConfig struct {
	BurpAddr    string
	DirectPorts []uint16
	BypassAll   bool
}

// RoutingUpdate 指定一次配置提交中要更新的字段。
type RoutingUpdate = policy.Update

// Server 是串联协议窥探与双通道转发的本地 SOCKS5 服务端。
type Server struct {
	listenAddr         string
	detector           *detector.Detector
	forwarder          *forwarder.Forwarder
	handshakeTimeout   time.Duration
	maxConns           int
	bypassAddrs        []string
	resolveClient      func(string, string) (uint32, string)
	authenticateClient func(string, string) bool
	onDecision         func(DecisionEvent)
	hooks              LifecycleHooks
	logger             *log.Logger

	policy *policy.Store

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.RWMutex
	ln         net.Listener
	actualAddr string
	closed     bool
	conns      map[net.Conn]struct{}

	wg sync.WaitGroup
}

// NewServer 根据给定配置创建 SOCKS5 Server。
func NewServer(cfg Config) *Server {
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	det := cfg.Detector
	if det == nil {
		det = detector.NewDefault()
	}
	fwd := cfg.Forwarder
	if fwd == nil {
		fwd = forwarder.NewDefault()
	}
	store := cfg.Policy
	if store == nil {
		store = policy.New()
		addr, ports := fwd.BurpAddr(), det.DirectPorts()
		_, _ = store.Update(policy.Update{BurpAddr: &addr, DirectPorts: &ports, BypassAll: &cfg.BypassAll})
	}
	det.UsePolicy(store)
	fwd.UsePolicy(store)
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = DefaultHandshakeTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	bypass := make([]string, len(cfg.BypassAddrs))
	copy(bypass, cfg.BypassAddrs)

	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{
		listenAddr:         listenAddr,
		detector:           det,
		forwarder:          fwd,
		handshakeTimeout:   hsTimeout,
		maxConns:           cfg.MaxConns,
		bypassAddrs:        bypass,
		resolveClient:      cfg.ResolveClient,
		authenticateClient: cfg.AuthenticateClient,
		onDecision:         cfg.OnDecision,
		hooks:              cfg.Hooks,
		logger:             cfg.Logger,
		policy:             store,
		ctx:                ctx,
		cancel:             cancel,
		conns:              make(map[net.Conn]struct{}),
	}
	return srv
}

// Addr 返回服务端实际绑定的监听地址（若尚未启动则返回配置的 ListenAddr）。
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.actualAddr != "" {
		return s.actualAddr
	}
	return s.listenAddr
}

func (s *Server) Policy() *policy.Store { return s.policy }
func (s *Server) BypassAll() bool       { return s.policy.Snapshot().BypassAll }
func (s *Server) SetBypassAll(v bool)   { _, _ = s.policy.Update(policy.Update{BypassAll: &v}) }

func routingConfig(n *policy.Snapshot) RoutingConfig {
	return RoutingConfig{n.BurpAddr, slices.Clone(n.SortedPorts), n.BypassAll}
}
func (s *Server) RoutingConfig() RoutingConfig { return routingConfig(s.policy.Snapshot()) }
func (s *Server) UpdateRoutingConfig(u RoutingUpdate) RoutingConfig {
	n, _ := s.policy.Update(u)
	return routingConfig(n)
}
func (s *Server) routeForPort(port uint16) (string, bool, bool) {
	n := s.policy.Snapshot()
	_, ok := n.DirectPorts[port]
	return n.BurpAddr, n.BypassAll, ok
}

func (s *Server) SetOverride(target string, action RouteAction) (OverrideRule, error) {
	return s.policy.SetOverride(target, action)
}
func (s *Server) DeleteOverride(target string) (bool, error) { return s.policy.DeleteOverride(target) }
func (s *Server) ClearOverrides()                            { s.policy.ClearOverrides() }
func (s *Server) Overrides() []OverrideRule                  { return slices.Clone(s.policy.Snapshot().SortedRules) }
func (s *Server) MatchOverride(host string, port uint16) (RouteAction, bool) {
	return s.policy.MatchOverride(host, port)
}

// Detector 返回当前关联的协议探测器实例。
func (s *Server) Detector() *detector.Detector {
	return s.detector
}

// Forwarder 返回当前关联的转发器实例。
func (s *Server) Forwarder() *forwarder.Forwarder {
	return s.forwarder
}

// ListenAndServe 在配置的 ListenAddr 上启动 TCP 监听并持续处理连接。
func (s *Server) ListenAndServe() error {
	ln, err := netutil.ListenLoopback(s.listenAddr)
	if err != nil {
		return fmt.Errorf("socks5 listen %s: %w", s.listenAddr, err)
	}
	return s.Serve(ln)
}

// Serve 使用给定的 net.Listener 接收并处理 SOCKS5 连接，直到 Server 被关闭或发生不可恢复错误。
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.ln = ln
	s.actualAddr = ln.Addr().String()
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("socks5 accept: %w", err)
		}

		if !s.trackConn(conn) {
			_ = conn.Close()
			continue
		}

		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

// Close 停止接收新连接、中断所有活跃连接并等待后台协程安全退出。
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closed = true
	ln := s.ln
	activeConns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		activeConns = append(activeConns, c)
	}
	s.mu.Unlock()

	s.cancel()

	var closeErr error
	if ln != nil {
		closeErr = ln.Close()
	}
	for _, c := range activeConns {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	}

	s.wg.Wait()
	return closeErr
}

func (s *Server) isClosed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if len(s.conns) >= s.maxConns {
		s.mu.Unlock()
		s.logf("socks5 connection limit reached (MaxConns=%d), rejecting %v", s.maxConns, c.RemoteAddr())
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) handleConn(clientConn net.Conn) {
	if err := clientConn.SetDeadline(time.Now().Add(s.handshakeTimeout)); err != nil {
		s.logf("set socks5 handshake deadline error: %v", err)
		return
	}

	processName, err := s.negotiateAuth(clientConn)
	if err != nil {
		if !s.isClosed() {
			s.logf("socks5 auth error from %s: %v", clientConn.RemoteAddr(), err)
		}
		return
	}

	targetHost, targetPort, err := readConnectRequest(clientConn)
	if err != nil {
		// ProxyBridge 后台会周期性发送 UDP ASSOCIATE (0x03) 探测，按协议返回 0x07 后静默关闭，避免刷屏误导用户。
		if !s.isClosed() && !errors.Is(err, errUDPAssociateUnsupported) {
			s.logf("socks5 request error from %s: %v", clientConn.RemoteAddr(), err)
		}
		return
	}

	if err := clientConn.SetDeadline(time.Time{}); err != nil {
		s.logf("clear socks5 handshake deadline error: %v", err)
		return
	}

	clientAddr := ""
	if clientConn.RemoteAddr() != nil {
		clientAddr = clientConn.RemoteAddr().String()
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	var pid uint32
	if processName == "" && s.resolveClient != nil && s.hooks.OnConnStart != nil && clientConn.LocalAddr() != nil {
		pid, processName = s.resolveClient(clientAddr, clientConn.LocalAddr().String())
	}
	now := time.Now()

	// 阻止连接回 SOCKS5 服务端自身监听端口，防止自连接死循环。
	if netutil.IsSameEndpoint(targetHost, targetPort, s.Addr()) {
		_ = writeReply(clientConn, repNotAllowed)
		rejectErr := fmt.Errorf("rejected self-loopback connection to socks5 %s", targetAddr)
		connID := s.emitConnStart(ConnStartEvent{
			PID:         pid,
			ProcessName: processName,
			Time:        now,
			ClientAddr:  clientAddr,
			TargetHost:  targetHost,
			TargetPort:  targetPort,
			TargetAddr:  targetAddr,
			Protocol:    "Loopback",
			Action:      ActionRejected,
			Reason:      "self-loopback",
		})
		s.emitConnEnd(connID, now, forwarder.RelayStats{}, rejectErr)
		s.logf("rejected self-loopback connection from %s to socks5 %s", clientAddr, targetAddr)
		return
	}

	snap := s.policy.Snapshot()
	burpAddr := snap.BurpAddr
	overrideAction, overridePinned := snap.MatchOverride(targetHost, targetPort)
	_, directPort := snap.DirectPorts[targetPort]
	action := ActionDirect
	protocol := detector.ProtoUnknown
	decisionTime := now
	var (
		reason     string
		trackProto string
		pinned     bool
		sni        string
		httpHost   string
		tlsVersion string
		weakTLS    bool
		buffered   []byte
		replied    bool
	)
	// 严格路由优先级：自回环/自身排除 > BypassAll 全局直连 > 目标覆盖规则（Pin） > DirectPorts 端口白名单 > 200ms 协议窥探
	switch {
	case s.shouldBypassBurp(targetHost, targetPort, burpAddr):
		reason, trackProto = "loopback-bypass", "Loopback"
	case snap.BypassAll:
		reason, trackProto = "bypass-all", "FastPath"
	case overridePinned:
		pinned = true
		action = overrideAction
		trackProto = "Pinned"
		if overrideAction == ActionBurp {
			reason = "override-burp"
		} else {
			reason = "override-direct"
		}
	case directPort:
		reason, trackProto = "port-whitelist", "FastPath"
	default:
		// Protocol detection needs application bytes, which most SOCKS5
		// clients send only after the CONNECT reply.
		if err := writeReply(clientConn, repSuccess); err != nil {
			s.logf("write socks5 success reply to %s: %v", clientAddr, err)
			return
		}
		replied = true
		result, err := s.detector.Peek(clientConn)
		if errors.Is(err, detector.ErrClientClosedBeforeData) {
			return
		}
		if err != nil {
			if !s.isClosed() {
				connID := s.emitConnStart(ConnStartEvent{
					PID:         pid,
					ProcessName: processName,
					Time:        time.Now(),
					ClientAddr:  clientAddr,
					TargetHost:  targetHost,
					TargetPort:  targetPort,
					TargetAddr:  targetAddr,
					Protocol:    string(detector.ProtoUnknown),
					Action:      ActionDirect,
					Reason:      "detect-error",
				})
				s.emitConnEnd(connID, now, forwarder.RelayStats{}, err)
				s.logf("detect protocol for %s error: %v", targetAddr, err)
			}
			return
		}
		decisionTime = time.Now()
		protocol = result.Protocol
		trackProto = string(protocol)
		sni = result.SNI
		httpHost = result.HTTPHost
		tlsVersion = result.TLSVersion
		weakTLS = result.WeakTLS
		buffered = result.Buffered
		switch override, source, ok := logicalOverride(snap, targetHost, targetPort, result); {
		case ok:
			action, pinned = override, true
			reason = "override-" + source + "-direct"
			if action == ActionBurp {
				reason = "override-" + source + "-burp"
			}
		case protocol == detector.ProtoHTTP:
			action, reason = ActionBurp, "peek-http"
		case protocol == detector.ProtoTLS:
			action, reason = ActionBurp, "peek-tls"
		default:
			reason = "peek-unknown"
		}
	}

	s.emitDecision(DecisionEvent{
		Time:       decisionTime,
		ClientAddr: clientAddr,
		TargetHost: targetHost,
		TargetPort: targetPort,
		TargetAddr: targetAddr,
		Protocol:   protocol,
		Action:     action,
		Reason:     reason,
		Pinned:     pinned,
		SNI:        sni,
		HTTPHost:   httpHost,
		TLSVersion: tlsVersion,
		WeakTLS:    weakTLS,
	})
	connID := s.emitConnStart(ConnStartEvent{
		PID:         pid,
		ProcessName: processName,
		Time:        decisionTime,
		ClientAddr:  clientAddr,
		TargetHost:  targetHost,
		TargetPort:  targetPort,
		TargetAddr:  targetAddr,
		Protocol:    trackProto,
		Action:      action,
		Reason:      reason,
		Pinned:      pinned,
		SNI:         sni,
		HTTPHost:    httpHost,
		TLSVersion:  tlsVersion,
		WeakTLS:     weakTLS,
	})

	var stats forwarder.RelayStats
	switch {
	case action == ActionBurp && !replied:
		stats, err = s.forwardPinnedBurp(clientConn, burpAddr, targetAddr, connID)
	case action == ActionBurp:
		stats, err = s.forwarder.BurpAtWithStats(s.ctx, clientConn, burpAddr, targetAddr, buffered)
	case replied:
		stats, err = s.forwarder.DirectWithStats(s.ctx, clientConn, targetAddr, buffered)
	default:
		stats, err = s.forwardDirect(clientConn, targetAddr)
	}
	s.emitConnEnd(connID, now, stats, s.normalizeForwardErr(err))
	if err != nil && !s.isClosed() {
		s.logf("forward (%s) %s error: %v", action, targetAddr, err)
	}
}

// Use the original target port even if the HTTP authority includes a port.
func logicalOverride(snap *policy.Snapshot, target string, port uint16, r detector.Result) (RouteAction, string, bool) {
	if len(snap.Overrides) == 0 {
		return "", "", false
	}
	for _, candidate := range []struct{ name, source string }{{r.SNI, "sni"}, {r.HTTPHost, "host"}} {
		host := netutil.NormalizeHost(candidate.name)
		if host == "" || host == target {
			continue
		}
		if a, ok := snap.MatchOverride(host, port); ok {
			return a, candidate.source, true
		}
	}
	return "", "", false
}

func (s *Server) forwardPinnedBurp(client net.Conn, burpAddr, target string, id uint64) (forwarder.RelayStats, error) {
	upstream, buf, err := s.forwarder.DialBurpConnect(s.ctx, burpAddr, target)
	if err != nil {
		_ = writeReply(client, directFailureReply(err))
		return forwarder.RelayStats{}, err
	}
	if err = writeConnectReply(client, upstream.LocalAddr()); err != nil {
		_ = upstream.Close()
		return forwarder.RelayStats{}, err
	}
	var opts forwarder.RelayOptions
	if update := s.hooks.OnConnMetaUpdate; update != nil {
		opts.OnFirstChunk = func(b []byte) { update(id, detector.InspectChunk(b)) }
	}
	return forwarder.RelayWithStats(s.ctx, client, upstream, nil, buf, opts)
}

func (s *Server) forwardDirect(clientConn net.Conn, targetAddr string) (forwarder.RelayStats, error) {
	targetConn, err := s.forwarder.DialDirect(s.ctx, targetAddr)
	if err != nil {
		_ = writeReply(clientConn, directFailureReply(err))
		return forwarder.RelayStats{}, err
	}
	defer targetConn.Close()
	if err := writeConnectReply(clientConn, targetConn.LocalAddr()); err != nil {
		return forwarder.RelayStats{}, fmt.Errorf("write socks5 success reply: %w", err)
	}
	return forwarder.RelayWithStats(s.ctx, clientConn, targetConn, nil, nil, forwarder.RelayOptions{})
}

func directFailureReply(err error) byte {
	// Winsock uses its own error numbers for connect failures.
	const (
		wsaNetUnreachable  = syscall.Errno(10051)
		wsaConnRefused     = syscall.Errno(10061)
		wsaHostUnreachable = syscall.Errno(10065)
	)
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || runtime.GOOS == "windows" && errors.Is(err, wsaConnRefused):
		return repConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH) || runtime.GOOS == "windows" && errors.Is(err, wsaNetUnreachable):
		return repNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH) ||
		runtime.GOOS == "windows" && errors.Is(err, wsaHostUnreachable) || errors.As(err, &dnsErr):
		return repHostUnreachable
	default:
		return repGeneralFailure
	}
}

func (s *Server) normalizeForwardErr(err error) error {
	if err == nil {
		return nil
	}
	if s.isClosed() && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (s *Server) shouldBypassBurp(targetHost string, targetPort uint16, burpAddr string) bool {
	if netutil.IsSameEndpoint(targetHost, targetPort, burpAddr) {
		return true
	}
	for _, addr := range s.bypassAddrs {
		if netutil.IsSameEndpoint(targetHost, targetPort, addr) {
			return true
		}
	}
	return false
}

func (s *Server) emitDecision(ev DecisionEvent) {
	if s.onDecision != nil {
		s.onDecision(ev)
	}
}

func (s *Server) emitConnStart(ev ConnStartEvent) uint64 {
	if s.hooks.OnConnStart != nil {
		return s.hooks.OnConnStart(ev)
	}
	return 0
}

func (s *Server) emitConnEnd(id uint64, start time.Time, stats forwarder.RelayStats, err error) {
	if s.hooks.OnConnEndStats != nil {
		s.hooks.OnConnEndStats(id, ConnEndStats{
			Duration:  time.Since(start),
			BytesUp:   stats.BytesUp,
			BytesDown: stats.BytesDown,
			Err:       err,
		})
	}
	if s.hooks.OnConnEnd != nil {
		s.hooks.OnConnEnd(id, err)
	}
}

func (s *Server) logf(format string, args ...any) {
	if s.logger != nil {
		s.logger.Printf(format, args...)
	}
}

var errUDPAssociateUnsupported = errors.New("socks5 UDP ASSOCIATE (0x03) is not supported")

func readConnectRequest(conn net.Conn) (string, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", 0, fmt.Errorf("read request header: %w", err)
	}
	if hdr[0] != socksVersion5 {
		return "", 0, fmt.Errorf("invalid request socks version: 0x%02x", hdr[0])
	}

	cmd := hdr[1]
	atyp := hdr[3]

	var host string
	switch atyp {
	case atypIPv4:
		var ipBuf [4]byte
		if _, err := io.ReadFull(conn, ipBuf[:]); err != nil {
			return "", 0, fmt.Errorf("read ipv4 address: %w", err)
		}
		host = net.IP(ipBuf[:]).String()

	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", 0, fmt.Errorf("read domain length: %w", err)
		}
		domainLen := int(lenBuf[0])
		if domainLen == 0 {
			var portDiscard [2]byte
			_, _ = io.ReadFull(conn, portDiscard[:])
			_ = writeReply(conn, repHostUnreachable)
			return "", 0, errors.New("empty domain name in request")
		}
		domainBuf := make([]byte, domainLen)
		if _, err := io.ReadFull(conn, domainBuf); err != nil {
			return "", 0, fmt.Errorf("read domain address: %w", err)
		}
		host = string(domainBuf)

	case atypIPv6:
		var ipBuf [16]byte
		if _, err := io.ReadFull(conn, ipBuf[:]); err != nil {
			return "", 0, fmt.Errorf("read ipv6 address: %w", err)
		}
		host = net.IP(ipBuf[:]).String()

	default:
		_ = writeReply(conn, repAddrTypeNotSupported)
		return "", 0, fmt.Errorf("unsupported address type: 0x%02x", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", 0, fmt.Errorf("read target port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	if cmd != cmdConnect {
		_ = writeReply(conn, repCmdNotSupported)
		if cmd == cmdUDPAssociate {
			return "", 0, errUDPAssociateUnsupported
		}
		return "", 0, fmt.Errorf("unsupported socks5 command: 0x%02x", cmd)
	}
	if port == 0 {
		_ = writeReply(conn, repGeneralFailure)
		return "", 0, errors.New("invalid target port 0")
	}
	if err := netutil.ValidateConnectTarget(net.JoinHostPort(host, strconv.Itoa(int(port)))); err != nil {
		_ = writeReply(conn, repHostUnreachable)
		return "", 0, err
	}

	return netutil.NormalizeHost(host), port, nil
}

func writeReply(conn net.Conn, rep byte) error {
	reply := [10]byte{
		socksVersion5,
		rep,
		0x00,     // RSV
		atypIPv4, // BND.ADDR type = IPv4 0.0.0.0:0
		0, 0, 0, 0,
		0, 0,
	}
	_, err := conn.Write(reply[:])
	return err
}

func writeConnectReply(conn net.Conn, localAddr net.Addr) error {
	addr, ok := localAddr.(*net.TCPAddr)
	if !ok {
		return writeReply(conn, repSuccess)
	}
	ip := addr.IP.To4()
	addressType := byte(atypIPv4)
	if ip == nil {
		ip = addr.IP.To16()
		addressType = atypIPv6
	}
	if ip == nil {
		return writeReply(conn, repSuccess)
	}
	reply := append([]byte{socksVersion5, repSuccess, 0x00, addressType}, ip...)
	reply = binary.BigEndian.AppendUint16(reply, uint16(addr.Port))
	_, err := conn.Write(reply)
	return err
}
