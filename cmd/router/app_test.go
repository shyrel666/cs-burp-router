package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cs-burp-router/internal/policy"
	"cs-burp-router/internal/web"
)

type dashboard struct {
	socks, base, token string
	client             *http.Client
}

func launch(t *testing.T, path string) (dashboard, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan dashboard, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{ListenAddr: "127.0.0.1:0", WebAddr: "localhost.:0", ConfigPath: path, Logger: log.New(io.Discard, "", 0),
			OnReady: func(addr, launch string) {
				base, token, _ := strings.Cut(launch, "/#session=")
				ready <- dashboard{addr, base, token, &http.Client{Timeout: 3 * time.Second}}
			}})
	}()
	var d dashboard
	select {
	case d = <-ready:
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("startup timed out")
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("shutdown timed out")
		}
		d.client.CloseIdleConnections()
	}
	t.Cleanup(stop)
	if d.token == "" {
		t.Fatal("no dashboard token")
	}
	return d, stop
}

func (d dashboard) api(t *testing.T, method, endpoint, body string, out any) {
	t.Helper()
	req, err := http.NewRequest(method, d.base+"/api/"+endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	resp, err := d.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s: %d %s", endpoint, resp.StatusCode, b)
	}
	if out != nil {
		if err = json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

func (d dashboard) request(t *testing.T, port int, want string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", d.socks, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := binary.BigEndian.AppendUint16([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1}, uint16(port))
	if _, err = conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 || reply[3] != 0 {
		t.Fatalf("SOCKS %x: %v", reply, err)
	}
	if _, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: Example.test.\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(conn)
	if err != nil || !strings.HasSuffix(string(b), want) {
		t.Fatalf("got %q, err=%v", b, err)
	}
}

func TestRunWebSOCKSRestart(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	defer direct.Close()
	port := direct.Listener.Addr().(*net.TCPAddr).Port
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			t.Errorf("expected CONNECT, got %s", r.Method)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		if _, err = http.ReadRequest(bufio.NewReader(c)); err != nil {
			t.Error(err)
			return
		}
		io.WriteString(c, "burp")
	}))
	defer proxy.Close()
	path := filepath.Join(t.TempDir(), policy.DefaultFilename)
	cfg := policy.Defaults()
	cfg.BurpAddr = proxy.Listener.Addr().String()
	cfg.Capacity = 42
	cfg.DirectPorts = []uint16{}
	cfg.Bridge.Processes = []string{"demo.exe"}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	d, stop := launch(t, path)
	d.api(t, "POST", "overrides", `{"target":"example.test","action":"Direct"}`, nil)
	d.request(t, port, "direct")
	d.api(t, "POST", "overrides", fmt.Sprintf(`{"target":"127.0.0.1:%d","action":"Burp"}`, port), nil)
	d.request(t, port, "burp")
	var list web.ConnectionsResponse
	for deadline := time.Now().Add(time.Second); ; {
		d.api(t, "GET", "connections", "", &list)
		if len(list.Connections) == 2 && list.Stats.Active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("incomplete stats %+v", list)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if list.Capacity != 42 || list.Connections[0].HTTPHost != "example.test" || list.Connections[0].Reason != "override-burp" || list.Connections[1].Reason != "override-host-direct" || list.Connections[1].BytesDown == 0 {
		t.Fatalf("%+v", list)
	}
	if runtime.GOOS == "windows" {
		exe, err := os.Executable()
		for _, rec := range list.Connections {
			if err != nil || rec.PID != uint32(os.Getpid()) || rec.ProcessName != filepath.Base(exe) {
				t.Fatalf("SOCKS attribution: %+v, want %d %q", rec, os.Getpid(), exe)
			}
		}
	}
	d.api(t, "DELETE", fmt.Sprintf("overrides?target=127.0.0.1:%d", port), "", nil)
	d.api(t, "POST", "config", `{"bypassAll":true,"directPorts":[25,22,25]}`, nil)
	streamReq, _ := http.NewRequest("GET", d.base+"/api/connections/stream", nil)
	streamReq.Header.Set("Authorization", "Bearer "+d.token)
	stream, err := d.client.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	stop()
	if _, err := io.ReadAll(stream.Body); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), d.token) || strings.Contains(string(data), "bypassAll") {
		t.Fatal("unexpected persisted state", err)
	}
	next, _ := launch(t, path)
	var restored web.ConfigResponse
	next.api(t, "GET", "config", "", &restored)
	if restored.BypassAll || next.token == d.token || len(restored.DirectPorts) != 2 || restored.BurpAddr != cfg.BurpAddr || len(restored.Bridge.Processes) != 1 {
		t.Fatal("restart failed", restored)
	}
	next.request(t, port, "direct")
	next.api(t, "DELETE", "overrides", "", nil)
	saved, err := policy.Load(path)
	if err != nil || len(saved.Overrides) != 0 {
		t.Fatal(saved, err)
	}
}

func TestRunStartupErrors(t *testing.T) {
	for _, opts := range []Options{{ListenAddr: "0.0.0.0:0"}, {ListenAddr: "127.0.0.1:0", WebAddr: "bad"}, {BurpAddr: "bad", BurpExplicit: true}} {
		opts.NoConfig = true
		if err := Run(t.Context(), opts); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}
