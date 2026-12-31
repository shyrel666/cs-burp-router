//go:build !windows

package bridge

// ResolveLocalTCPClient is available only on Windows.
func ResolveLocalTCPClient(clientAddr, serverAddr string) (uint32, string) {
	return 0, ""
}
