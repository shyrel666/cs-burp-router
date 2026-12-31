package policy

import (
	"slices"
	"sync"
	"testing"
)

func TestSnapshot(t *testing.T) {
	s := New()
	orig := s.Snapshot()
	ch, unsub := s.Subscribe()
	addr := "LOCALHOST.:8081"
	ports := []uint16{80, 22, 80}
	bypass := true
	n, err := s.Update(Update{&addr, &ports, &bypass})
	ports[0] = 0
	if err != nil || n.BurpAddr != "localhost:8081" || !n.BypassAll || !slices.Equal(n.SortedPorts, []uint16{22, 80}) || orig.BypassAll {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err = s.Update(Update{DirectPorts: &ports}); err == nil || s.Snapshot() != n {
		t.Fatal("invalid update committed")
	}
	if _, err = s.SetOverride("Z.", ActionDirect); err != nil {
		t.Fatal(err)
	}
	s.SetOverride("z:443", ActionBurp)
	s.SetOverride("a", ActionBurp)
	old := s.Snapshot()
	if a, ok := old.MatchOverride("Z.", 443); !ok || a != ActionBurp || old.SortedRules[0].Target != "a" {
		t.Fatal(old)
	}
	if ok, err := s.DeleteOverride("Z.:443"); !ok || err != nil {
		t.Fatal(err)
	}
	if a, _ := s.MatchOverride("z", 443); a != ActionDirect {
		t.Fatal(a)
	}
	s.ClearOverrides()
	if len(old.Overrides) != 3 || len(n.Overrides) != 0 || len(s.Snapshot().SortedRules) != 0 {
		t.Fatal("snapshot mutated")
	}
	if len(ch) != 1 {
		t.Fatal("expected coalesced update")
	}
	unsub()
	<-ch
	s.ClearOverrides()
	if len(ch) != 0 {
		t.Fatal("unsubscribe")
	}
}

func TestConcurrentPolicy(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 300 {
				if i%2 == 0 {
					s.SetOverride("test", ActionBurp)
					s.DeleteOverride("test")
					s.Update(Update{BypassAll: new(j%2 == 0)})
				} else {
					n := s.Snapshot()
					if len(n.SortedRules) != len(n.Overrides) {
						t.Error("inconsistent")
					}
					n.MatchOverride("test", 443)
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkSnapshot(b *testing.B) {
	s := New()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = s.Snapshot().BypassAll
		}
	})
}
