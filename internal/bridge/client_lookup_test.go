package bridge

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveLocalTCPClient(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(addr, func(t *testing.T) {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				if addr == "[::1]:0" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer ln.Close()
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			client, server := peer.RemoteAddr().String(), peer.LocalAddr().String()
			m := NewManager(ManagerConfig{SkipBinaryLookup: true})
			for range 2 {
				pid, name := m.ResolveClient(client, server)
				if runtime.GOOS == "windows" {
					exe, err := os.Executable()
					if err != nil || pid != uint32(os.Getpid()) || name != filepath.Base(exe) {
						t.Fatalf("%s -> %s: %d %q, want %d %q", client, server, pid, name, os.Getpid(), exe)
					}
				} else if pid != 0 || name != "" {
					t.Fatal(pid, name)
				}
			}
			m.pid = os.Getpid()
			if pid, name := m.ResolveClient(client, server); pid != 0 || name != "" {
				t.Fatal("reported bridge itself", pid, name)
			}
			for _, other := range []string{"", "203.0.113.4:1234", "127.0.0.2:1", client} {
				if pid, name := ResolveLocalTCPClient(client, other); pid != 0 || name != "" {
					t.Fatal("wrong peer", other, pid, name)
				}
			}
		})
	}
}
