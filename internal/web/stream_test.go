package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"cs-burp-router/internal/bridge"
	"cs-burp-router/internal/policy"
)

func TestStreamBridgePolicyAndHealth(t *testing.T) {
	out, input := io.Pipe()
	proc := &webMockBridgeProc{pid: 4321, stdoutR: out, stdoutW: input, exitCh: make(chan error, 1)}
	manager := bridge.NewManager(bridge.ManagerConfig{
		TempDir: t.TempDir(), SkipBinaryLookup: true,
		Runner: func(string, []string) (bridge.ManagedProcess, error) { return proc, nil },
	})
	defer manager.Shutdown()
	burp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer burp.Close()
	cfg := policy.Defaults()
	cfg.BurpAddr = burp.Addr().String()
	srv := NewServer(Config{Bridge: manager, Policy: policy.Open("", cfg)})
	base := startDashboard(t, srv)
	client := dashboardClient(t, srv, base)
	client.Timeout = 5 * time.Second
	open := func(query string) *bufio.Reader {
		t.Helper()
		resp, err := client.Get(base + "/api/connections/stream" + query)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatal(resp.Status)
		}
		return bufio.NewReader(resp.Body)
	}
	read := func(reader *bufio.Reader, event string, out any) {
		t.Helper()
		header, err := reader.ReadString('\n')
		if err != nil || header != "event: "+event+"\n" {
			t.Fatalf("want %s, got %q: %v", event, header, err)
		}
		data, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(data, "data: ") {
			t.Fatal(data, err)
		}
		if err = json.Unmarshal([]byte(strings.TrimPrefix(data, "data: ")), out); err != nil {
			t.Fatal(err)
		}
		if blank, err := reader.ReadString('\n'); err != nil || blank != "\n" {
			t.Fatal(blank, err)
		}
	}
	checkDelay := func(start time.Time, event string) {
		t.Helper()
		elapsed := time.Since(start)
		t.Logf("%s received after %v", event, elapsed)
		if elapsed >= 300*time.Millisecond {
			t.Fatalf("%s took %v", event, elapsed)
		}
	}
	first, second := open(""), open("?initial=all")
	var connections ConnectionsResponse
	var status bridge.StatusSnapshot
	var snapshot policyEvent
	var health healthResponse
	read(first, "connections", &connections)
	read(second, "connections", &connections)
	read(second, "policy", &snapshot)
	read(second, "bridge", &status)
	read(second, "health", &health)
	if connections.Stats == nil || snapshot.BurpAddr != cfg.BurpAddr || status.State != bridge.StateStopped || !health.Reachable || health.BurpAddr != cfg.BurpAddr {
		t.Fatal(connections, snapshot, status, health)
	}
	start := time.Now()
	if err := manager.Start([]string{"app.exe"}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*bufio.Reader{first, second} {
		read(r, "bridge", &status)
		if status.State != bridge.StateRunning || status.PID != proc.pid || len(status.Logs) != 1 {
			t.Fatal(status)
		}
	}
	checkDelay(start, "bridge start")
	start = time.Now()
	if _, err := fmt.Fprintln(input, "new line"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*bufio.Reader{first, second} {
		read(r, "bridge", &status)
		if status.LogCount != 2 || len(status.Logs) != 1 || status.Logs[0] != "[stdout] new line" {
			t.Fatal(status)
		}
	}
	checkDelay(start, "bridge log")
	start = time.Now()
	resp, err := client.Post(base+"/api/overrides", "application/json", strings.NewReader(`{"target":"App.local.","action":"Direct"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	for _, r := range []*bufio.Reader{first, second} {
		read(r, "policy", &snapshot)
		if len(snapshot.Overrides) != 1 || snapshot.Overrides[0].Target != "app.local" || snapshot.Overrides[0].Action != policy.ActionDirect {
			t.Fatal(snapshot)
		}
	}
	checkDelay(start, "policy override")
	start = time.Now()
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*bufio.Reader{first, second} {
		read(r, "bridge", &status)
		if status.State != bridge.StateStopped || len(status.Logs) != 1 || status.Logs[0] != "[bridge] stopped" {
			t.Fatal(status)
		}
	}
	checkDelay(start, "bridge stop")
	next, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	addr := next.Addr().String()
	if _, err = srv.policy.Update(policy.Update{BurpAddr: &addr, BypassAll: new(true)}); err != nil {
		t.Fatal(err)
	}
	read(second, "policy", &snapshot)
	read(second, "health", &health)
	if !snapshot.BypassAll || snapshot.BurpAddr != addr || health.BurpAddr != addr || !health.Reachable {
		t.Fatal(snapshot, health)
	}
	// A new reader gets the entire window regardless of the first two cursors.
	reconnected := open("?initial=all")
	read(reconnected, "connections", &connections)
	read(reconnected, "policy", &snapshot)
	read(reconnected, "bridge", &status)
	if len(status.Logs) != 3 || !snapshot.BypassAll || len(snapshot.Overrides) != 1 {
		t.Fatal(status, snapshot)
	}
}

func TestStreamControlBurstAndIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(Config{})
		defer srv.Close()
		w := streamRecorder{httptest.NewRecorder(), make(chan string, 512)}
		req := httptest.NewRequest("GET", "/api/connections/stream", nil)
		go srv.handleConnectionsStream(w, req)
		synctest.Wait()
		if event := <-w.events; !strings.HasPrefix(event, "event: connections\n") {
			t.Fatal(event)
		}
		for i := range 100 {
			if _, err := srv.policy.Update(policy.Update{BypassAll: new(i%2 == 1)}); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		time.Sleep(99 * time.Millisecond)
		synctest.Wait()
		if len(w.events) != 0 {
			t.Fatal("control burst sent too early")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(w.events) != 1 {
			t.Fatal("expected one coalesced policy event")
		}
		if event := <-w.events; !strings.HasPrefix(event, "event: policy\n") || !strings.Contains(event, `"bypassAll":true`) {
			t.Fatal(event)
		}
		time.Sleep(14900 * time.Millisecond)
		synctest.Wait()
		if len(w.events) != 1 || <-w.events != ": keepalive\n\n" {
			t.Fatal("expected only heartbeat at 15s")
		}
	})
}

// Browsers and HTTP transports may preconnect an extra socket and leave it
// without a request while using an existing connection for the SSE stream.
func TestStreamShutdownWithUnusedConnection(t *testing.T) {
	srv := NewServer(Config{})
	accepted := make(chan struct{}, 2)
	observe := srv.httpServer.ConnState
	srv.httpServer.ConnState = func(c net.Conn, state http.ConnState) {
		if observe != nil {
			observe(c, state)
		}
		if state == http.StateNew {
			accepted <- struct{}{}
		}
	}
	base := startDashboard(t, srv)
	client := dashboardClient(t, srv, base)
	client.Timeout = 2 * time.Second
	resp, err := client.Get(base + "/api/connections/stream?initial=all")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-accepted
	idle, err := net.DialTimeout("tcp", strings.TrimPrefix(base, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("unused connection not accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown blocked by unused connection: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
}
