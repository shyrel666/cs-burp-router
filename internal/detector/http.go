package detector

import (
	"bytes"
	"net"
	"strings"

	"cs-burp-router/internal/netutil"
)

var httpMethodPrefixes = [...]string{
	"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ",
	"TRACE ", "PRI ", "PROPFIND ", "PROPPATCH ", "MKCOL ", "COPY ", "MOVE ",
	"LOCK ", "UNLOCK ", "REPORT ", "MERGE ",
}

// matchCandidatePrefix 仅在现有字节仍是某个候选的严格前缀时要求继续读取。
func matchCandidatePrefix(buf []byte) (matched Protocol, mayStillMatch bool) {
	if len(buf) == 0 {
		return ProtoUnknown, true
	}
	if buf[0] == tlsRecordTypeHandshake {
		if len(buf) == 1 {
			return ProtoUnknown, true
		}
		if buf[1] == 0x03 {
			return ProtoTLS, false
		}
		return ProtoUnknown, false
	}
	for _, method := range httpMethodPrefixes {
		n := min(len(buf), len(method))
		if string(buf[:n]) == method[:n] {
			if n == len(method) {
				return ProtoHTTP, false
			}
			return ProtoUnknown, true
		}
	}
	return ProtoUnknown, false
}

// ParseHTTPHost 只扫描首包前 4 KiB 内的完整头行，不将截断的值或正文当作主机名。
func ParseHTTPHost(buf []byte) string {
	buf = buf[:min(len(buf), 4096)]
	_, headers, _ := bytes.Cut(buf, []byte("\n"))
	var result string
	for len(headers) > 0 {
		line, rest, ok := bytes.Cut(headers, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if !ok || len(line) == 0 {
			break
		}
		if result != "" && (line[0] == ' ' || line[0] == '\t') {
			return ""
		}
		headers = rest
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || !bytes.EqualFold(name, []byte("Host")) {
			continue
		}
		if result != "" {
			return ""
		}
		host := string(bytes.Trim(value, " \t"))
		if strings.Contains(host, ":") && !strings.HasSuffix(host, "]") {
			if netutil.ValidateConnectTarget(host) != nil {
				return ""
			}
			host, _, _ = net.SplitHostPort(host)
		}
		result = netutil.NormalizeHost(host)
		if result == "" {
			return ""
		}
	}
	return result
}
