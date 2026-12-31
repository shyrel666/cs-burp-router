package tracker

import (
	"sync"
	"time"
)

const (
	// DefaultCapacity 是内存环形缓冲默认保留的最大连接记录条数。
	DefaultCapacity = 500
	// 已淘汰但尚未结束的连接只保留 ID，结束时仍需更新累计统计。
	evictedActive = -1
)

// 识别协议常量（用于看板展示与记录归类）。
const (
	ProtoHTTP     = "HTTP"
	ProtoTLS      = "TLS/HTTPS"
	ProtoUnknown  = "TCP/Unknown"
	ProtoFastPath = "FastPath"
	ProtoLoopback = "Loopback"
	ProtoPinned   = "Pinned"
)

// 路由动作常量。
const (
	ActionBurp     = "Burp"
	ActionDirect   = "Direct"
	ActionRejected = "Rejected"
)

// 连接生命周期状态常量。
const (
	StatusActive = "Active"
	StatusClosed = "Closed"
	StatusError  = "Error"
)

// Record 表示单条连接的完整追踪快照。
type Record struct {
	ID          uint64    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	ClientAddr  string    `json:"clientAddr,omitempty"`
	ProcessName string    `json:"processName,omitempty"`
	PID         uint32    `json:"pid,omitempty"`
	Target      string    `json:"target"`
	Protocol    string    `json:"protocol"`
	Action      string    `json:"action"`
	Status      string    `json:"status"`
	Error       string    `json:"error"`
	Pinned      bool      `json:"pinned,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	TLSVersion  string    `json:"tlsVersion,omitempty"`
	WeakTLS     bool      `json:"weakTLS,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	HTTPHost    string    `json:"httpHost,omitempty"`
	DurationMs  int64     `json:"durationMs,omitempty"`
	BytesUp     int64     `json:"bytesUp,omitempty"`
	BytesDown   int64     `json:"bytesDown,omitempty"`
}

// StartEntry 定义新连接进入路由阶段时写入追踪器的初始字段。
type StartEntry struct {
	Timestamp   time.Time
	ClientAddr  string
	ProcessName string
	PID         uint32
	Target      string
	Protocol    string
	Action      string
	Pinned      bool
	SNI         string
	TLSVersion  string
	WeakTLS     bool
	Reason      string
	HTTPHost    string
	DurationMs  int64
	BytesUp     int64
	BytesDown   int64
}

// FinishStats 表示连接结束时的耗时及双向流量。
type FinishStats struct {
	DurationMs int64
	BytesUp    int64
	BytesDown  int64
}

// MetaPatch 用于补充探测元数据，空字符串保留原值，WeakTLS 随 TLSVersion 更新。
type MetaPatch struct {
	Protocol   string
	SNI        string
	HTTPHost   string
	TLSVersion string
	WeakTLS    bool
}

// Stats 是最近一次 Clear 以来的累计统计，独立于当前窗口容量。
type Stats struct {
	TotalSeen   uint64 `json:"totalSeen"`
	Active      int    `json:"active"`
	BurpTotal   uint64 `json:"burpTotal"`
	DirectTotal uint64 `json:"directTotal"`
	ErrorTotal  uint64 `json:"errorTotal"`
}

// Tracker 维护固定容量的并发安全连接环形缓冲区，并支持实时变更订阅。
type Tracker struct {
	mu       sync.RWMutex
	capacity int
	buf      []Record
	head     int
	count    int
	nextID   uint64
	byID     map[uint64]int
	stats    Stats

	subMu sync.Mutex
	subs  map[chan struct{}]struct{}
}

// New 创建指定容量的连接追踪器；capacity <= 0 时使用 DefaultCapacity (500)。
func New(capacity int) *Tracker {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Tracker{
		capacity: capacity,
		buf:      make([]Record, capacity),
		byID:     make(map[uint64]int, capacity),
		subs:     make(map[chan struct{}]struct{}),
	}
}

// Capacity 返回环形缓冲区的最大容量。
func (t *Tracker) Capacity() int {
	return t.capacity
}

// Len 返回当前已缓存的连接记录条数。
func (t *Tracker) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.count
}

// Start 记录一条新连接（初始状态为 Active），返回唯一递增记录 ID。
func (t *Tracker) Start(entry StartEntry) uint64 {
	ts := entry.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	t.mu.Lock()
	t.nextID++
	id := t.nextID

	if t.count == t.capacity {
		old := &t.buf[t.head]
		if old.Status == StatusActive {
			t.byID[old.ID] = evictedActive
		} else {
			delete(t.byID, old.ID)
		}
	} else {
		t.count++
	}

	t.stats.TotalSeen++
	t.stats.Active++
	switch entry.Action {
	case ActionBurp:
		t.stats.BurpTotal++
	case ActionDirect:
		t.stats.DirectTotal++
	}
	t.buf[t.head] = Record{
		Reason:      entry.Reason,
		HTTPHost:    entry.HTTPHost,
		DurationMs:  entry.DurationMs,
		BytesUp:     entry.BytesUp,
		BytesDown:   entry.BytesDown,
		ID:          id,
		Timestamp:   ts,
		ClientAddr:  entry.ClientAddr,
		ProcessName: entry.ProcessName,
		PID:         entry.PID,
		Target:      entry.Target,
		Protocol:    entry.Protocol,
		Action:      entry.Action,
		Status:      StatusActive,
		Error:       "",
		Pinned:      entry.Pinned,
		SNI:         entry.SNI,
		TLSVersion:  entry.TLSVersion,
		WeakTLS:     entry.WeakTLS,
	}
	t.byID[id] = t.head
	t.head = (t.head + 1) % t.capacity
	t.mu.Unlock()

	t.notify()
	return id
}

// Finish 保留已有流量字段，仅更新结束状态。
func (t *Tracker) Finish(id uint64, err error) {
	t.finish(id, nil, err)
}

// FinishWithStats 记录最终状态、双向字节数和耗时。同一连接仅结算一次。
func (t *Tracker) FinishWithStats(id uint64, stats FinishStats, err error) {
	t.finish(id, &stats, err)
}

func (t *Tracker) finish(id uint64, stats *FinishStats, err error) {
	t.mu.Lock()
	idx, ok := t.byID[id]
	if !ok || (idx != evictedActive && t.buf[idx].Status != StatusActive) {
		t.mu.Unlock()
		return
	}
	t.stats.Active--
	if err != nil {
		t.stats.ErrorTotal++
	}
	if idx == evictedActive {
		delete(t.byID, id)
	} else {
		rec := &t.buf[idx]
		rec.Status = StatusClosed
		if err != nil {
			rec.Status = StatusError
			rec.Error = err.Error()
		}
		if stats != nil {
			rec.DurationMs = stats.DurationMs
			rec.BytesUp = stats.BytesUp
			rec.BytesDown = stats.BytesDown
		}
	}
	t.mu.Unlock()
	t.notify()
}

// UpdateMeta 只更新仍在窗口内的记录，忽略已清空或淘汰的 ID。
func (t *Tracker) UpdateMeta(id uint64, patch MetaPatch) {
	t.mu.Lock()
	idx, ok := t.byID[id]
	if !ok || idx == evictedActive {
		t.mu.Unlock()
		return
	}
	rec := &t.buf[idx]
	if patch.Protocol != "" {
		rec.Protocol = patch.Protocol
	}
	if patch.SNI != "" {
		rec.SNI = patch.SNI
	}
	if patch.HTTPHost != "" {
		rec.HTTPHost = patch.HTTPHost
	}
	if patch.TLSVersion != "" {
		rec.TLSVersion = patch.TLSVersion
		rec.WeakTLS = patch.WeakTLS
	}
	t.mu.Unlock()
	t.notify()
}

// Stats 返回累计统计的副本。
func (t *Tracker) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.stats
}

// List 按时间倒序（最新连接在前）返回当前所有连接记录的深拷贝切片。
func (t *Tracker) List() []Record {
	list, _ := t.Snapshot()
	return list
}

// Snapshot 在同一读锁下获取窗口和累计统计，保证同一响应中的数据一致。
func (t *Tracker) Snapshot() ([]Record, Stats) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Record, t.count)
	for i := 0; i < t.count; i++ {
		idx := (t.head - 1 - i + 2*t.capacity) % t.capacity
		out[i] = t.buf[idx]
	}
	return out, t.stats
}

// Clear 清空当前所有缓存的连接记录（保留单调递增的 nextID 防止旧连接关闭时误改新记录）。
func (t *Tracker) Clear() {
	t.mu.Lock()
	clear(t.buf)
	clear(t.byID)
	t.stats = Stats{}
	t.head = 0
	t.count = 0
	t.mu.Unlock()

	t.notify()
}

// Subscribe 注册一个非阻塞变更通知通道，供 SSE 实时流监听；调用返回的取消函数即可解除订阅。
func (t *Tracker) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	t.subMu.Lock()
	t.subs[ch] = struct{}{}
	t.subMu.Unlock()

	unsubscribe := func() {
		t.subMu.Lock()
		delete(t.subs, ch)
		t.subMu.Unlock()
	}
	return ch, unsubscribe
}

func (t *Tracker) notify() {
	t.subMu.Lock()
	for ch := range t.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	t.subMu.Unlock()
}
