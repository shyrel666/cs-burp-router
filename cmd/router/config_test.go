package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cs-burp-router/internal/policy"
)

func TestConfigPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.json")
	var logs bytes.Buffer
	load := func(disabled, explicit bool) *policy.Store {
		t.Helper()
		s, err := loadPolicy(path, disabled, policy.DefaultBurpAddr, explicit, log.New(&logs, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	load(true, false).SetOverride("test", policy.ActionBurp)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	raw := []byte(`{"version":1,"burpAddr":"localhost:8888","bypassAll":true}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if load(false, false).Snapshot().BurpAddr != "localhost:8888" || load(false, true).Snapshot().BurpAddr != policy.DefaultBurpAddr {
		t.Fatal("wrong precedence")
	}
	s := load(true, false)
	if s.Snapshot().BurpAddr != policy.DefaultBurpAddr || s.Snapshot().BypassAll {
		t.Fatal("disabled config loaded")
	}
	s.ClearOverrides()
	if got, _ := os.ReadFile(path); !bytes.Equal(got, raw) {
		t.Fatal("disabled config modified")
	}
	os.WriteFile(path, []byte("{"), 0600)
	if load(false, false).Snapshot().BurpAddr != policy.DefaultBurpAddr || !strings.Contains(logs.String(), "WARNING") {
		t.Fatal(logs.String())
	}
}
