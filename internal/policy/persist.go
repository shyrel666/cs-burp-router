package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"cs-burp-router/internal/netutil"
	"cs-burp-router/internal/tracker"
)

const DefaultFilename = "cs-burp-router.json"

var ErrPersist = errors.New("cannot save routing configuration")

// FileConfig deliberately excludes session credentials and transient state.
type FileConfig struct {
	Version     int            `json:"version"`
	BurpAddr    string         `json:"burpAddr"`
	DirectPorts []uint16       `json:"directPorts"`
	Overrides   []OverrideRule `json:"overrides"`
	Capacity    int            `json:"capacity"`
	Bridge      BridgeConfig   `json:"bridge"`
}

type BridgeConfig struct {
	Processes     []string `json:"processes"`
	TargetDomains string   `json:"targetDomains"`
}

func Defaults() FileConfig {
	return FileConfig{
		Version:     1,
		BurpAddr:    DefaultBurpAddr,
		DirectPorts: DefaultDirectPorts(),
		Overrides:   []OverrideRule{},
		Capacity:    tracker.DefaultCapacity,
		Bridge:      BridgeConfig{Processes: []string{}, TargetDomains: "*"},
	}
}

// Load starts with defaults so an omitted port list differs from an empty one.
// An empty path disables all disk access.
func Load(path string) (FileConfig, error) {
	c := Defaults()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return Defaults(), err
	}
	c.Version = 0
	if err = json.Unmarshal(b, &c); err != nil {
		return Defaults(), err
	}
	// Tracker preallocates both the ring and the ID index.
	if c.Version != 1 || c.Capacity < 1 || c.Capacity > 1_000_000 || c.DirectPorts == nil || slices.Contains(c.DirectPorts, 0) {
		return Defaults(), errors.New("invalid configuration version, capacity or direct ports")
	}
	c.BurpAddr, err = netutil.ValidateHostPort(c.BurpAddr)
	if err != nil {
		return Defaults(), err
	}
	for i, r := range c.Overrides {
		key, err := netutil.NormalizeOverrideTarget(r.Target)
		if err != nil {
			return Defaults(), err
		}
		if err = ValidateOverrideAction(r.Action); err != nil {
			return Defaults(), err
		}
		c.Overrides[i].Target = key
	}
	return c, nil
}

// Open constructs a fresh store from a validated configuration. Startup
// never rewrites a missing or malformed file.
func Open(path string, c FileConfig) *Store {
	s := &Store{path: path, subscribers: make(map[chan struct{}]struct{})}
	n := &Snapshot{BurpAddr: c.BurpAddr, Capacity: c.Capacity, Bridge: c.Bridge}
	n.setPorts(c.DirectPorts)
	n.Bridge.Processes = slices.Clone(c.Bridge.Processes)
	rules := make(map[string]RouteAction, len(c.Overrides))
	for _, r := range c.Overrides {
		rules[r.Target] = r.Action
	}
	n.setRules(rules)
	s.snap.Store(n)
	return s
}

func (s *Store) SetBridge(b BridgeConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := *s.Snapshot()
	n.Bridge = b
	n.Bridge.Processes = slices.Clone(b.Processes)
	return s.publish(&n, true)
}

func save(path string, n *Snapshot) error {
	c := FileConfig{Version: 1, BurpAddr: n.BurpAddr, DirectPorts: n.SortedPorts, Overrides: n.SortedRules, Capacity: n.Capacity, Bridge: n.Bridge}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(c); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
