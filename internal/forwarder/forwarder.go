package forwarder

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"

	"cs-burp-router/internal/netutil"
	"cs-burp-router/internal/policy"
)

const (
	// DefaultBurpAddr 是本地 Burp Suite 代理默认监听地址。
	DefaultBurpAddr = policy.DefaultBurpAddr
	// DefaultDialTimeout 是连接目标或 Burp 的默认拨号超时。
	DefaultDialTimeout = 10 * time.Second
	// DefaultHandshakeTimeout 是与 Burp 建立 HTTP CONNECT 隧道的默认握手超时。
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultHalfCloseTimeout 限制单向 EOF 后反向数据的排空时间。
	DefaultHalfCloseTimeout       = 30 * time.Second
	maxConnectResponseHeaderBytes = 64 << 10
)

// DialFunc 定义建立底层网络连接的函数签名，便于测试注入自定义拨号逻辑。
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Config 定义转发器的配置项。
type Config struct {
	BurpAddr         string
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	DialContext      DialFunc
}

// Forwarder 提供 Direct 直连和 Burp HTTP CONNECT 隧道两种双向透传通道。
type Forwarder struct {
	policy           *policy.Store
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	dialContext      DialFunc
}

// New 根据配置创建并发安全的 Forwarder。
func New(cfg Config) *Forwarder {
	store := policy.New()
	if cfg.BurpAddr != "" {
		_, _ = store.Update(policy.Update{BurpAddr: &cfg.BurpAddr})
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultHandshakeTimeout
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: dialTimeout}
		dialFn = dialer.DialContext
	}

	return &Forwarder{
		policy:           store,
		dialTimeout:      dialTimeout,
		handshakeTimeout: handshakeTimeout,
		dialContext:      dialFn,
	}
}

// NewDefault 使用默认配置创建 Forwarder。
func NewDefault() *Forwarder {
	return New(Config{})
}

// BurpAddr 获取当前配置的 Burp 代理地址（并发安全）。
func (f *Forwarder) BurpAddr() string {
	return f.policy.Snapshot().BurpAddr
}

// UsePolicy binds the shared store during server construction, before serving.
func (f *Forwarder) UsePolicy(store *policy.Store) { f.policy = store }
func (f *Forwarder) SetBurpAddr(addr string)       { _, _ = f.policy.Update(policy.Update{BurpAddr: &addr}) }

// Direct 直接与目标 host:port 建立 TCP 连接，先写入 Peek 缓冲字节后双向透传。
func (f *Forwarder) Direct(ctx context.Context, clientConn net.Conn, targetAddr string, peeked []byte) error {
	_, err := f.DirectWithStats(ctx, clientConn, targetAddr, peeked)
	return err
}

// DirectWithStats 建立直连，并返回实际转发的流量与耗时。
func (f *Forwarder) DirectWithStats(ctx context.Context, clientConn net.Conn, targetAddr string, peeked []byte) (RelayStats, error) {
	targetConn, err := f.DialDirect(ctx, targetAddr)
	if err != nil {
		_ = clientConn.Close()
		return RelayStats{}, err
	}
	return RelayWithStats(ctx, clientConn, targetConn, peeked, nil, RelayOptions{})
}

// DialDirect 建立直连，供需要先确认上游连接再应答的调用方使用。
func (f *Forwarder) DialDirect(ctx context.Context, targetAddr string) (net.Conn, error) {
	conn, err := f.dialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("direct dial %s: %w", targetAddr, err)
	}
	return conn, nil
}

// Burp 向当前配置的 Burp 代理建立 CONNECT 隧道并双向透传。
func (f *Forwarder) Burp(ctx context.Context, clientConn net.Conn, targetAddr string, peeked []byte) error {
	return f.BurpAt(ctx, clientConn, f.BurpAddr(), targetAddr, peeked)
}

// BurpAt 向本次路由所选的 Burp 地址建立 CONNECT 隧道。
func (f *Forwarder) BurpAt(ctx context.Context, clientConn net.Conn, burpAddr, targetAddr string, peeked []byte) error {
	_, err := f.BurpAtWithStats(ctx, clientConn, burpAddr, targetAddr, peeked)
	return err
}

// BurpAtWithStats 只统计隧道内流量，不计入 CONNECT 握手报文。
func (f *Forwarder) BurpAtWithStats(ctx context.Context, clientConn net.Conn, burpAddr, targetAddr string, peeked []byte) (RelayStats, error) {
	conn, buf, err := f.DialBurpConnect(ctx, burpAddr, targetAddr)
	if err != nil {
		_ = clientConn.Close()
		return RelayStats{}, err
	}
	return RelayWithStats(ctx, clientConn, conn, peeked, buf, RelayOptions{})
}

// DialBurpConnect returns an established tunnel and any bytes already read
// after the CONNECT response. The caller owns the connection on success.
func (f *Forwarder) DialBurpConnect(ctx context.Context, burpAddr, targetAddr string) (conn net.Conn, buffered []byte, err error) {
	if err := ValidateTargetAddr(targetAddr); err != nil {
		return nil, nil, err
	}
	burpConn, err := f.dialContext(ctx, "tcp", burpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial burp %s: %w", burpAddr, err)
	}
	defer func() {
		if err != nil {
			_ = burpConn.Close()
		}
	}()
	stopClosing := context.AfterFunc(ctx, func() { _ = burpConn.Close() })
	defer stopClosing()

	if err := burpConn.SetDeadline(time.Now().Add(f.handshakeTimeout)); err != nil {
		return nil, nil, fmt.Errorf("set burp handshake deadline: %w", err)
	}

	connectReqRaw := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err := writeAll(burpConn, []byte(connectReqRaw)); err != nil {
		return nil, nil, fmt.Errorf("send CONNECT %s to burp %s: %w", targetAddr, burpAddr, err)
	}

	br := bufio.NewReader(io.LimitReader(burpConn, maxConnectResponseHeaderBytes))
	if err := readConnectResponse(br); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("CONNECT %s via burp %s: %w", targetAddr, burpAddr, err)
	}

	if err := burpConn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, fmt.Errorf("clear burp handshake deadline: %w", err)
	}

	var burpBuffered []byte
	if n := br.Buffered(); n > 0 {
		burpBuffered = make([]byte, n)
		if _, err := io.ReadFull(br, burpBuffered); err != nil {
			return nil, nil, fmt.Errorf("drain burp buffered tunnel bytes: %w", err)
		}
	}

	return burpConn, burpBuffered, nil
}

// ValidateTargetAddr 检查可作为 CONNECT authority 和 TCP 目标的地址。
func ValidateTargetAddr(addr string) error {
	return netutil.ValidateConnectTarget(addr)
}

func readConnectResponse(br *bufio.Reader) error {
	reader := textproto.NewReader(br)
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return fmt.Errorf("read CONNECT status: %w", err)
		}
		proto, status, _ := strings.Cut(line, " ")
		if major, _, ok := http.ParseHTTPVersion(proto); !ok || major != 1 {
			return errors.New("invalid CONNECT response version")
		}
		code, _, _ := strings.Cut(status, " ")
		n, err := strconv.Atoi(code)
		if len(code) != 3 || err != nil || n < 100 || n > 599 {
			return errors.New("invalid CONNECT response status")
		}
		// A successful CONNECT switches to tunnel bytes immediately after the
		// header section, regardless of any HTTP body framing fields.
		if _, err := reader.ReadMIMEHeader(); err != nil {
			return fmt.Errorf("read CONNECT headers: %w", err)
		}
		switch {
		case n >= 200 && n < 300:
			return nil
		case n >= 200 || n == http.StatusSwitchingProtocols:
			return fmt.Errorf("CONNECT rejected with status %d", n)
		}
	}
}

type closeWriter interface {
	CloseWrite() error
}

func closeWriteOrConn(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// RelayStats 是实际写入两端的应用数据字节数（含预读）和中继耗时。
type RelayStats struct {
	BytesUp   int64
	BytesDown int64
	Duration  time.Duration
}

// RelayOptions 控制半关闭后的排空时限，零值采用默认值。
type RelayOptions struct {
	HalfCloseTimeout time.Duration
	// OnFirstChunk runs once in the upload pump when no client bytes were peeked.
	OnFirstChunk func([]byte)
}

var relayBufPool = sync.Pool{
	New: func() any { return new([32 << 10]byte) },
}

// Relay 先转发双方已缓冲的字节，再双向拷贝并关闭连接。
func Relay(ctx context.Context, clientConn, upstreamConn net.Conn, clientPeeked, upstreamPeeked []byte) error {
	_, err := RelayWithStats(ctx, clientConn, upstreamConn, clientPeeked, upstreamPeeked, RelayOptions{})
	return err
}

// RelayWithStats 等待两个方向都退出后返回统计。双工传输期间不设排空超时。
func RelayWithStats(ctx context.Context, clientConn, upstreamConn net.Conn, clientPeeked, upstreamPeeked []byte, opts RelayOptions) (RelayStats, error) {
	start := time.Now()
	timeout := opts.HalfCloseTimeout
	if timeout <= 0 {
		timeout = DefaultHalfCloseTimeout
	}
	closeBoth := func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	defer closeBoth()

	done := make(chan error, 2)
	pump := func(dst, src net.Conn, peeked []byte, total *int64, inspect func([]byte)) {
		n, err := writeAll(dst, peeked)
		*total = int64(n)
		if err == nil {
			buf := relayBufPool.Get().(*[32 << 10]byte)
			// 隐藏 TCPConn 的 WriterTo / ReaderFrom，避免跳过池化缓冲区。
			var copied int64
			if inspect != nil && len(peeked) == 0 {
				sniffer := firstChunkSniffer{src, inspect}
				copied, err = sniffer.copyFirst(dst, buf[:])
			}
			if err == nil {
				var rest int64
				rest, err = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, buf[:])
				copied += rest
			} else if errors.Is(err, io.EOF) {
				err = nil
			}
			relayBufPool.Put(buf)
			*total += copied
		}
		if err != nil {
			closeBoth()
		} else {
			closeWriteOrConn(dst)
			// 反向既可能阻塞在读，也可能阻塞在写。
			deadline := time.Now().Add(timeout)
			_ = dst.SetReadDeadline(deadline)
			_ = src.SetWriteDeadline(deadline)
		}
		done <- err
	}

	var stats RelayStats
	go pump(upstreamConn, clientConn, clientPeeked, &stats.BytesUp, opts.OnFirstChunk)
	go pump(clientConn, upstreamConn, upstreamPeeked, &stats.BytesDown, nil)
	err := firstRelayError(<-done, <-done)
	stats.Duration = time.Since(start)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return stats, err
}

func firstRelayError(errs ...error) error {
	for _, err := range errs {
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			return err
		}
	}
	return nil
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
