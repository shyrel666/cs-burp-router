package netutil

import "testing"

func TestAddresses(t *testing.T) {
	for raw, want := range map[string]string{
		"  EXAMPLE.com. ": "example.com", "LOCALHOST.:0080": "localhost:80", "127.0.0.1:80": "127.0.0.1:80",
		"[2001:0DB8:0:0:0:0:0:1]:443": "[2001:db8::1]:443", "[::1]": "::1", "::ffff:127.0.0.1": "127.0.0.1", "2001:db8::1": "2001:db8::1",
	} {
		if got, err := NormalizeOverrideTarget(raw); err != nil || got != want {
			t.Errorf("%q = %q, %v", raw, got, err)
		}
	}
	for _, bad := range []string{"", "a..b", "x..", "a:0", "a:65536", "a:+1", "a b:80", "[x]:80", "bad/x", "[fe80::1%4]:80", "fe80::1%4", "a:80\r\n", "\tx:80", "x\x7f:80", "@host", "[::1]x:9", "a :80"} {
		if got, err := NormalizeOverrideTarget(bad); err == nil {
			t.Errorf("accepted %q as %q", bad, got)
		}
		if ValidateConnectTarget(bad) == nil {
			t.Errorf("accepted %q for CONNECT", bad)
		}
	}
	if ValidateConnectTarget("[::1]:8888") != nil || ValidateConnectTarget(" example.test:80") == nil {
		t.Fatal("invalid authority validation")
	}
}

func TestEndpoints(t *testing.T) {
	for _, a := range []string{"[::1]:80", "localhost.:80", "127.0.0.2:080", "0.0.0.0:80", "[::]:80", ":80"} {
		if !SameLocalEndpoint(a, "127.0.0.1:80") || SameLocalEndpoint(a, "localhost:81") {
			t.Error(a)
		}
	}
	if !IsSameEndpoint("EXAMPLE.", 80, "example:80") || IsSameEndpoint("example", 80, "localhost:80") || SameLocalEndpoint("bad", "bad") || SameLocalEndpoint("x:1", "bad") {
		t.Fatal("endpoint match")
	}
	for _, a := range []string{"[::]:0", "0.0.0.0:1234", "example.com:0", "host"} {
		if ln, err := ListenLoopback(a); err == nil {
			ln.Close()
			t.Error(a)
		}
	}
	ln, err := ListenLoopback("LOCALHOST.:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}
