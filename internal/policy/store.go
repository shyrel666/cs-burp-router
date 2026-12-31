// Package policy publishes immutable routing snapshots to the data plane.
package policy

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"cs-burp-router/internal/netutil"
)

const DefaultBurpAddr = "127.0.0.1:8080"

func DefaultDirectPorts() []uint16 { return []uint16{21, 22, 25, 1433, 1521, 3306, 5432, 6379, 27017} }

type RouteAction string

const (
	ActionBurp     RouteAction = "Burp"
	ActionDirect   RouteAction = "Direct"
	ActionRejected RouteAction = "Rejected"
)

type OverrideRule struct {
	Target string      `json:"target"`
	Action RouteAction `json:"action"`
}

// Snapshot and all its maps and slices are read-only once published.
// Load it once per connection, including both stages of the decision.
type Snapshot struct {
	BurpAddr    string
	DirectPorts map[uint16]struct{}
	SortedPorts []uint16
	BypassAll   bool
	Overrides   map[string]RouteAction
	SortedRules []OverrideRule
	Bridge      BridgeConfig
	Capacity    int
}

func (s *Snapshot) MatchOverride(host string, port uint16) (RouteAction, bool) {
	if len(s.Overrides) == 0 {
		return "", false
	}
	host = netutil.NormalizeHost(host)
	if host == "" {
		return "", false
	}
	if a, ok := s.Overrides[net.JoinHostPort(host, strconv.Itoa(int(port)))]; ok {
		return a, true
	}
	a, ok := s.Overrides[host]
	return a, ok
}

type Update struct {
	BurpAddr    *string
	DirectPorts *[]uint16
	BypassAll   *bool
}

type Store struct {
	path        string
	mu          sync.Mutex
	snap        atomic.Pointer[Snapshot]
	subscribers map[chan struct{}]struct{}
}

func New() *Store {
	return Open("", Defaults())
}

func (s *Store) Snapshot() *Snapshot { return s.snap.Load() }

func (s *Store) MatchOverride(host string, port uint16) (RouteAction, bool) {
	return s.Snapshot().MatchOverride(host, port)
}

func (n *Snapshot) setPorts(ports []uint16) {
	n.DirectPorts = make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		n.DirectPorts[p] = struct{}{}
	}
	n.SortedPorts = slices.Sorted(maps.Keys(n.DirectPorts))
	if n.SortedPorts == nil {
		n.SortedPorts = []uint16{}
	}
}

func (s *Store) Update(u Update) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.Snapshot()
	n := *prev
	if u.BurpAddr != nil {
		addr, err := netutil.ValidateHostPort(*u.BurpAddr)
		if err != nil {
			return s.Snapshot(), err
		}
		n.BurpAddr = addr
	}
	if u.DirectPorts != nil {
		if slices.Contains(*u.DirectPorts, 0) {
			return s.Snapshot(), errors.New("invalid port 0")
		}
		n.setPorts(*u.DirectPorts)
	}
	if u.BypassAll != nil {
		n.BypassAll = *u.BypassAll
	}
	// A bypass switch must work even when the portable directory is read-only.
	persist := n.BurpAddr != prev.BurpAddr || !slices.Equal(n.SortedPorts, prev.SortedPorts)
	if err := s.publish(&n, persist); err != nil {
		return prev, err
	}
	return &n, nil
}

func ValidateOverrideAction(action RouteAction) error {
	if action != ActionBurp && action != ActionDirect {
		return fmt.Errorf("invalid override action %q: must be Direct or Burp", action)
	}
	return nil
}

func (s *Store) SetOverride(target string, action RouteAction) (OverrideRule, error) {
	key, err := netutil.NormalizeOverrideTarget(target)
	if err != nil {
		return OverrideRule{}, err
	}
	if err = ValidateOverrideAction(action); err != nil {
		return OverrideRule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rules := maps.Clone(s.Snapshot().Overrides)
	rules[key] = action
	if err := s.replaceRules(rules); err != nil {
		return OverrideRule{}, err
	}
	return OverrideRule{key, action}, nil
}

func (s *Store) DeleteOverride(target string) (bool, error) {
	key, err := netutil.NormalizeOverrideTarget(target)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Snapshot().Overrides[key]; !ok {
		return false, nil
	}
	rules := maps.Clone(s.Snapshot().Overrides)
	delete(rules, key)
	err = s.replaceRules(rules)
	return err == nil, err
}

func (s *Store) ClearOverrides() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceRules(map[string]RouteAction{})
}

func (s *Store) replaceRules(rules map[string]RouteAction) error {
	n := *s.Snapshot()
	n.setRules(rules)
	return s.publish(&n, true)
}

func (n *Snapshot) setRules(rules map[string]RouteAction) {
	n.Overrides = rules
	n.SortedRules = make([]OverrideRule, 0, len(rules))
	for k, a := range rules {
		n.SortedRules = append(n.SortedRules, OverrideRule{k, a})
	}
	slices.SortFunc(n.SortedRules, func(a, b OverrideRule) int { return strings.Compare(a.Target, b.Target) })
}

// publish is called with the write mutex held. Slow subscribers coalesce.
func (s *Store) publish(n *Snapshot, persist bool) error {
	if persist && s.path != "" {
		if err := save(s.path, n); err != nil {
			return fmt.Errorf("%w: %w", ErrPersist, err)
		}
	}
	s.snap.Store(n)
	for ch := range s.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *Store) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		s.mu.Unlock()
	}
}
