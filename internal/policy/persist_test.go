package policy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPortableConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, DefaultFilename)
	cfg, err := Load(path)
	if err != nil || cfg.Capacity != 500 {
		t.Fatal(cfg, err)
	}
	cfg.Capacity = 777
	s := Open(path, cfg)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file created before change")
	}
	if _, err = s.Update(Update{BurpAddr: new("HOST.:8081"), DirectPorts: &[]uint16{}, BypassAll: new(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetOverride("Name.:443", ActionDirect); err != nil {
		t.Fatal(err)
	}
	if err = s.SetBridge(BridgeConfig{[]string{"client.exe"}, ""}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"bypassAll", "sessionToken", "pid", "logs"} {
		if strings.Contains(string(data), key) {
			t.Fatal(key)
		}
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	n := Open(path, cfg).Snapshot()
	if n.BypassAll || n.BurpAddr != "host:8081" || n.Capacity != 777 || len(n.DirectPorts) != 0 || n.Overrides["name:443"] != ActionDirect || !slices.Equal(n.Bridge.Processes, []string{"client.exe"}) || n.Bridge.TargetDomains != "" {
		t.Fatalf("%+v", n)
	}
	if _, err = s.DeleteOverride("name:443"); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || len(cfg.Overrides) != 0 {
		t.Fatal(cfg, err)
	}
	broken := Open(dir, Defaults())
	if _, err = broken.SetOverride("new", ActionDirect); !errors.Is(err, ErrPersist) || len(broken.Snapshot().Overrides) != 0 {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("temp file leak", entries, err)
	}
}

func TestBypassWithoutWritableConfig(t *testing.T) {
	// A missing parent makes CreateTemp fail even with administrator privileges.
	s := Open(filepath.Join(t.TempDir(), "missing", DefaultFilename), Defaults())
	ch, unsub := s.Subscribe()
	defer unsub()
	for _, u := range []Update{{BypassAll: new(true)}, {BypassAll: new(false), DirectPorts: new(DefaultDirectPorts())}} {
		n, err := s.Update(u)
		if err != nil || n.BypassAll != *u.BypassAll || s.Snapshot() != n || len(ch) != 1 {
			t.Fatal(n, err)
		}
		<-ch
	}
	prev := s.Snapshot()
	if n, err := s.Update(Update{BypassAll: new(true), BurpAddr: new("localhost:8081")}); !errors.Is(err, ErrPersist) || n != prev || s.Snapshot() != prev || len(ch) != 0 {
		t.Fatal("mixed update must fail atomically", n, err)
	}
}

func TestBadFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, raw := range []string{"{", "null", `{"version":2}`, `{"version":1,"burpAddr":"bad"}`, `{"version":1,"capacity":-1}`, `{"version":1,"overrides":[{"target":"x","action":"bad"}]}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := Load(path); err == nil || cfg.BurpAddr != DefaultBurpAddr {
			t.Fatal(raw, cfg, err)
		}
	}
}
