package socks5

import (
	"slices"

	"cs-burp-router/internal/netutil"
	"cs-burp-router/internal/policy"
)

// Compatibility adapters for users of the original SOCKS5 API.
type OverrideRule = policy.OverrideRule

func ValidateOverrideAction(a RouteAction) error         { return policy.ValidateOverrideAction(a) }
func NormalizeOverrideTarget(raw string) (string, error) { return netutil.NormalizeOverrideTarget(raw) }

type OverrideStore struct{ store *policy.Store }

func NewOverrideStore() *OverrideStore { return &OverrideStore{policy.New()} }
func (st *OverrideStore) Set(target string, action RouteAction) (OverrideRule, error) {
	return st.store.SetOverride(target, action)
}
func (st *OverrideStore) Delete(target string) (bool, error) { return st.store.DeleteOverride(target) }
func (st *OverrideStore) Clear()                             { st.store.ClearOverrides() }
func (st *OverrideStore) List() []OverrideRule               { return slices.Clone(st.store.Snapshot().SortedRules) }
func (st *OverrideStore) Match(host string, port uint16) (RouteAction, bool) {
	return st.store.MatchOverride(host, port)
}
