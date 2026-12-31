package web

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"cs-burp-router/internal/policy"
)

const streamWriteTimeout = 3 * time.Second

type policyEvent struct {
	ConfigResponse
	Overrides []policy.OverrideRule `json:"overrides"`
}

// One handler owns all writes and all cursors for this SSE subscription.
type dashboardStream struct {
	server            *Server
	writer            http.ResponseWriter
	controller        *http.ResponseController
	logCursor         uint64
	publishedBurpAddr string
	previousHealth    healthResponse
	healthResults     chan healthResponse
	checking          bool
}

func (d *dashboardStream) write(frame string) error {
	if err := d.controller.SetWriteDeadline(time.Now().Add(streamWriteTimeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(d.writer, frame); err != nil {
		return err
	}
	if err := d.controller.Flush(); err != nil {
		return err
	}
	return d.controller.SetWriteDeadline(time.Time{})
}

func (d *dashboardStream) send(name string, data any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return d.write("event: " + name + "\ndata: " + string(payload) + "\n\n")
}

func (d *dashboardStream) sendBridge() error {
	st := d.server.bridge.StatusSince(d.logCursor)
	d.logCursor = st.LogCursor
	return d.send("bridge", st)
}

func (d *dashboardStream) sendPolicy() error {
	n := d.server.policy.Snapshot()
	if err := d.send("policy", policyEvent{d.server.configResponse(n), n.SortedRules}); err != nil {
		return err
	}
	if n.BurpAddr != d.publishedBurpAddr {
		d.publishedBurpAddr = n.BurpAddr
		d.previousHealth = healthResponse{}
		d.probe()
	}
	return nil
}

// A slow Burp address must never delay connection or control frames. A single
// buffered result lets an in-flight probe finish even after the reader leaves.
func (d *dashboardStream) probe() {
	if d.healthResults != nil && !d.checking {
		d.checking = true
		go func() { d.healthResults <- d.server.healthSnapshot() }()
	}
}

func (d *dashboardStream) sendHealth(result healthResponse) error {
	d.checking = false
	if result.BurpAddr != d.publishedBurpAddr {
		// An address update may still be in the policy coalescing window.
		// Retry only if that policy was already sent while this probe ran.
		if d.publishedBurpAddr == d.server.burpAddr() {
			d.probe()
		}
		return nil
	}
	if result == d.previousHealth {
		return nil
	}
	d.previousHealth = result
	return d.send("health", result)
}

func (s *Server) handleConnectionsStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "only GET is allowed")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	notifyCh, unsubscribe := s.tracker.Subscribe()
	defer unsubscribe()
	bridgeCh, unsubscribeBridge := s.bridge.Subscribe()
	defer unsubscribeBridge()
	policyCh, unsubscribePolicy := s.policy.Subscribe()
	defer unsubscribePolicy()

	stream := dashboardStream{server: s, writer: w, controller: http.NewResponseController(w)}
	if stream.send("connections", s.connectionsSnapshot()) != nil {
		return
	}
	lastSent := time.Now()

	// The dashboard requests a complete baseline on every (re)connect.
	// Legacy clients receive only connections at startup, then all changes.
	var healthTick <-chan time.Time
	if r.URL.Query().Get("initial") == "all" {
		stream.healthResults = make(chan healthResponse, 1)
		if stream.sendPolicy() != nil || stream.sendBridge() != nil {
			return
		}
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		healthTick = tick.C
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	timer := time.NewTimer(s.streamCoalesceWindow)
	timer.Stop()
	defer timer.Stop()
	var flush <-chan time.Time
	updates := notifyCh

	// One trailing window for both control topics. A nil input means that
	// topic is dirty. Drain it before reading the corresponding snapshot.
	const controlWindow = 100 * time.Millisecond
	controls := time.NewTimer(controlWindow)
	controls.Stop()
	defer controls.Stop()
	var controlsDue <-chan time.Time
	schedule := func() {
		if controlsDue == nil {
			controls.Reset(controlWindow)
			controlsDue = controls.C
		}
	}
	bridgeUpdates, policyUpdates := bridgeCh, policyCh

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-bridgeUpdates:
			bridgeUpdates = nil
			schedule()
			continue
		case <-policyUpdates:
			policyUpdates = nil
			schedule()
			continue
		case <-controlsDue:
			controlsDue = nil
			if bridgeUpdates == nil {
				bridgeUpdates = bridgeCh
				drainNotification(bridgeCh)
				if stream.sendBridge() != nil {
					return
				}
			}
			if policyUpdates == nil {
				policyUpdates = policyCh
				drainNotification(policyCh)
				if stream.sendPolicy() != nil {
					return
				}
			}
			continue
		case <-healthTick:
			stream.probe()
			continue
		case result := <-stream.healthResults:
			if stream.sendHealth(result) != nil {
				return
			}
			continue
		case <-updates:
			if remaining := s.streamCoalesceWindow - time.Since(lastSent); remaining > 0 {
				// 等待补推期间停读单槽通知，突发事件无需逐个唤醒处理。
				timer.Reset(remaining)
				flush, updates = timer.C, nil
				continue
			}
		case <-flush:
			flush, updates = nil, notifyCh
			// 只合并快照前的通知，序列化期间的新变更留到下一帧。
			drainNotification(notifyCh)
		case <-heartbeat.C:
			if err := stream.write(": keepalive\n\n"); err != nil {
				return
			}
			continue
		}
		if err := stream.send("connections", s.connectionsSnapshot()); err != nil {
			return
		}
		lastSent = time.Now()
	}
}

func drainNotification(ch <-chan struct{}) {
	select {
	case <-ch:
	default:
	}
}
