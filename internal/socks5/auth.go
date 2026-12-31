package socks5

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
)

// ProxyBridge 4.3.0 offers both 00 and 02, in that order. Prefer 02 when
// enabled and never retry a failed subnegotiation as an anonymous session.
func (s *Server) negotiateAuth(conn net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", fmt.Errorf("read greeting header: %w", err)
	}
	if hdr[0] != socksVersion5 {
		return "", fmt.Errorf("unsupported socks version: 0x%02x", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", fmt.Errorf("read auth methods: %w", err)
	}
	method := byte(authNoAcceptable)
	switch {
	case s.authenticateClient != nil && slices.Contains(methods, authUserPass):
		method = authUserPass
	case slices.Contains(methods, authNone):
		method = authNone
	}
	if _, err := conn.Write([]byte{socksVersion5, method}); err != nil {
		return "", fmt.Errorf("write auth selection: %w", err)
	}
	switch method {
	case authNone:
		return "", nil
	case authUserPass:
		name, password, err := readCredentials(conn)
		if err != nil || !s.authenticateClient(name, password) {
			_, _ = conn.Write([]byte{1, 1})
			return "", errors.New("RFC 1929 authentication failed")
		}
		_, err = conn.Write([]byte{1, 0})
		return name, err
	default:
		return "", errors.New("no acceptable auth method")
	}
}

func readCredentials(r io.Reader) (string, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", "", err
	}
	if hdr[0] != 1 || hdr[1] == 0 {
		return "", "", errors.New("invalid RFC 1929 header")
	}
	// Read the password length along with the username.
	name := make([]byte, int(hdr[1])+1)
	if _, err := io.ReadFull(r, name); err != nil {
		return "", "", err
	}
	length := name[hdr[1]]
	if length == 0 {
		return "", "", errors.New("empty RFC 1929 password")
	}
	password := make([]byte, length)
	if _, err := io.ReadFull(r, password); err != nil {
		return "", "", err
	}
	return string(name[:hdr[1]]), string(password), nil
}
