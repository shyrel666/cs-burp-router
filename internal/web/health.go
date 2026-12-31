package web

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

type healthResponse struct {
	BurpAddr  string `json:"burpAddr"`
	Reachable bool   `json:"reachable"`
}

type healthCache struct {
	mu      sync.Mutex
	result  healthResponse
	expires time.Time
}

// Serialize cache misses so concurrent tabs share a single TCP probe.
// The cache is keyed by address, so a configuration change is immediate.
func (s *Server) healthSnapshot() healthResponse {
	h := &s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	addr := s.burpAddr()
	if h.result.BurpAddr == addr && time.Now().Before(h.expires) {
		return h.result
	}
	ctx, cancel := context.WithTimeout(s.ctx, 750*time.Millisecond)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = conn.Close()
	}
	h.result = healthResponse{addr, err == nil}
	h.expires = time.Now().Add(3 * time.Second)
	return h.result
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.healthSnapshot())
}
