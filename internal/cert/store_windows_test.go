package cert

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestWindowsFallbackAndSHA256(t *testing.T) {
	raw := []byte("dummy encoded certificate")
	var locations []uint32
	scope, warn, err := installRoot(raw, true, func(loc uint32, _ []byte) error {
		locations = append(locations, loc)
		if loc == certSystemStoreLocalMachine {
			return errors.New("denied")
		}
		return nil
	})
	if err != nil || scope != "CurrentUser" || !strings.Contains(warn, "denied") || len(locations) != 2 || locations[1] != certSystemStoreCurrentUser {
		t.Fatal(scope, warn, err, locations)
	}
	ctx := &syscall.CertContext{EncodedCert: &raw[0], Length: uint32(len(raw))}
	fp := fmt.Sprintf("%X", sha256.Sum256(raw))
	if !matchesFingerprint(ctx, fp) || !shouldRemoveCertContext(ctx, fp) || matchesFingerprint(ctx, sha1Hex(raw)) || shouldRemoveCertContext(ctx, strings.Repeat("0", 64)) {
		t.Fatal("fingerprint mismatch")
	}
}
