//go:build windows

package bridge

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
)

type cachedImage struct {
	name    string
	expires time.Time
}

var clientImages = struct {
	sync.Mutex
	names map[uint32]cachedImage
}{names: make(map[uint32]cachedImage)}

func clientImageName(pid uint32) string {
	clientImages.Lock()
	defer clientImages.Unlock()
	now := time.Now()
	if hit, ok := clientImages.names[pid]; ok && now.Before(hit.expires) {
		return hit.name
	}
	name := ""
	if path := queryProcessImagePath(pid); path != "" {
		name = filepath.Base(path)
	}
	if len(clientImages.names) >= 512 {
		clear(clientImages.names)
	}
	clientImages.names[pid] = cachedImage{name, now.Add(3 * time.Second)}
	return name
}

// ResolveLocalTCPClient looks up the client side of a loopback connection.
// Only cache the executable name. Ephemeral ports may be reused immediately.
func ResolveLocalTCPClient(clientAddr, serverAddr string) (uint32, string) {
	client, err := netip.ParseAddrPort(clientAddr)
	if err != nil || !client.Addr().IsLoopback() || client.Port() == 0 {
		return 0, ""
	}
	server, err := netip.ParseAddrPort(serverAddr)
	if err != nil || !server.Addr().IsLoopback() || server.Port() == 0 {
		return 0, ""
	}
	src, dst := client.Addr().Unmap(), server.Addr().Unmap()
	if src.Is4() != dst.Is4() {
		return 0, ""
	}
	// MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID. Scan the raw
	// table in place to avoid allocating entries for unrelated sockets.
	af, size, srcIP, srcPort, dstIP, dstPort := uint32(afInet), tcpRow4Size, 4, 8, 12, 16
	if src.Is6() {
		af, size, srcIP, srcPort, dstIP, dstPort = afInet6, tcpRow6Size, 0, 20, 24, 44
	}
	raw, err := getExtendedTCPTableRaw(af)
	if err != nil || len(raw) < 4 {
		return 0, ""
	}
	count := min(int(binary.LittleEndian.Uint32(raw)), (len(raw)-4)/size)
	for i := range count {
		row := raw[4+i*size:][:size]
		if binary.BigEndian.Uint16(row[srcPort:]) != client.Port() ||
			binary.BigEndian.Uint16(row[dstPort:]) != server.Port() ||
			!bytes.Equal(row[srcIP:srcIP+src.BitLen()/8], src.AsSlice()) ||
			!bytes.Equal(row[dstIP:dstIP+dst.BitLen()/8], dst.AsSlice()) {
			continue
		}
		if pid := binary.LittleEndian.Uint32(row[size-4:]); pid != 0 {
			return pid, clientImageName(pid)
		}
	}
	return 0, ""
}
