//go:build !cgo

// Package rsrc links the icon, version and asInvoker manifest in static builds.
// MinGW supplies its own executable manifest for external builds such as -race.
package rsrc
