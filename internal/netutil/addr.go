// Package netutil validates the addresses shared by the dashboard and the router.
package netutil

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// NormalizeHost returns an empty string for invalid hosts. Internal service
// names may include underscores. Scoped IPv6 addresses are never accepted.
func NormalizeHost(raw string) string {
	h := strings.Trim(raw, " ")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
		if !strings.Contains(h, ":") {
			return ""
		}
	}
	if strings.Contains(h, ":") {
		ip, err := netip.ParseAddr(h)
		if err != nil || ip.Zone() != "" {
			return ""
		}
		return ip.Unmap().String()
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return strings.ToLower(h)
}

func split(addr string, allowZero bool) (string, uint16, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil || host != strings.TrimSpace(host) || addr != net.JoinHostPort(host, p) {
		return "", 0, errors.New("invalid host:port address")
	}
	host = NormalizeHost(host)
	if host == "" {
		return "", 0, errors.New("invalid target host")
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 && !allowZero {
		return "", 0, errors.New("invalid target port")
	}
	return host, uint16(port), nil
}

func ValidateHostPort(raw string) (string, error) {
	host, port, err := split(strings.Trim(raw, " "), false)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// ValidateConnectTarget accepts only an authority safe to write verbatim.
func ValidateConnectTarget(addr string) error {
	_, _, err := split(addr, false)
	return err
}

func NormalizeOverrideTarget(raw string) (string, error) {
	if h := NormalizeHost(raw); h != "" {
		return h, nil
	}
	return ValidateHostPort(raw)
}

func IsLoopbackOrUnspecified(host string) bool {
	h := NormalizeHost(host)
	if host == "" || h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func IsSameEndpoint(hostA string, portA uint16, addrB string) bool {
	hostB, p, err := net.SplitHostPort(addrB)
	if err != nil {
		return false
	}
	portB, err := strconv.ParseUint(p, 10, 16)
	if err != nil || uint16(portB) != portA {
		return false
	}
	a, b := NormalizeHost(hostA), NormalizeHost(hostB)
	return a != "" && a == b ||
		IsLoopbackOrUnspecified(hostA) && IsLoopbackOrUnspecified(hostB)
}

func SameLocalEndpoint(addrA, addrB string) bool {
	h, p, err := net.SplitHostPort(addrA)
	if err != nil {
		return false
	}
	port, err := strconv.ParseUint(p, 10, 16)
	return err == nil && IsSameEndpoint(h, uint16(port), addrB)
}

// ListenLoopback permits port zero for OS-assigned listeners.
func ListenLoopback(addr string) (net.Listener, error) {
	host, port, err := split(addr, true)
	if err != nil {
		return nil, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("listen host must be a loopback address")
	}
	return net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}
