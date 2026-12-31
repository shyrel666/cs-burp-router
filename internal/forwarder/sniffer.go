package forwarder

import (
	"bytes"
	"net"
)

// firstChunkSniffer only wraps the first ordinary relay read. The subsequent
// copy and half-close operate on the original connection.
type firstChunkSniffer struct {
	net.Conn
	inspect func([]byte)
}

func (c firstChunkSniffer) copyFirst(dst net.Conn, buf []byte) (int64, error) {
	n, readErr := c.Read(buf)
	if n == 0 {
		return 0, readErr
	}
	chunk := bytes.Clone(buf[:n])
	written, err := writeAll(dst, buf[:n])
	c.inspect(chunk)
	if err != nil {
		return int64(written), err
	}
	return int64(written), readErr
}
