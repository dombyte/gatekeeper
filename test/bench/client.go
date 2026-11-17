package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Mode says how a Request is sent.
type Mode int

const (
	// ModeVerify sends the request to /verify with the X-Forwarded-* headers, as a reverse
	// proxy's forward-auth call does.
	ModeVerify Mode = iota
	// ModeOriginal sends the original request (to a reverse proxy), with the client IP in
	// X-Forwarded-For.
	ModeOriginal
)

// encode builds the raw HTTP/1.1 request once; the load loop only writes bytes.
func encode(r Request, mode Mode, path string) []byte {
	var b bytes.Buffer
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	switch mode {
	case ModeVerify:
		fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: gatekeeper:8080\r\n", path)
		fmt.Fprintf(&b, "X-Forwarded-For: %s\r\nX-Forwarded-Host: %s\r\n", r.IP, r.Host)
		fmt.Fprintf(&b, "X-Forwarded-Uri: %s\r\nX-Forwarded-Method: %s\r\n", r.Path, r.Method)
	case ModeOriginal:
		fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, r.Path, r.Host)
		fmt.Fprintf(&b, "X-Forwarded-For: %s\r\n", r.IP)
	}
	for _, k := range keys {
		// The reverse proxy adds its own forwarded headers to the original request.
		if mode == ModeOriginal && (strings.HasPrefix(k, "X-Forwarded-") || k == "X-Real-Ip") {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", k, r.Headers[k])
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// conn is one keep-alive HTTP/1.1 connection with one request in flight at a time.
type conn struct {
	c net.Conn
	r *bufio.Reader
}

func dial(addr string) (*conn, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &conn{c: c, r: bufio.NewReaderSize(c, 16<<10)}, nil
}

var errNoLength = errors.New("response without Content-Length")

// do sends a pre-encoded request and reads the response; it returns the status code.
// Only Content-Length bodies are supported (gatekeeper and the proxy setups send them).
func (c *conn) do(req []byte) (int, error) {
	if _, err := c.c.Write(req); err != nil {
		return 0, err
	}
	line, err := c.r.ReadSlice('\n')
	if err != nil {
		return 0, err
	}
	if len(line) < 12 || !bytes.HasPrefix(line, []byte("HTTP/1.")) {
		return 0, fmt.Errorf("bad status line %q", line)
	}
	status, err := strconv.Atoi(string(line[9:12]))
	if err != nil {
		return 0, err
	}
	length, closeConn := -1, false
	for {
		h, err := c.r.ReadSlice('\n')
		if err != nil {
			return 0, err
		}
		if len(h) <= 2 {
			break
		}
		name, value, ok := bytes.Cut(h, []byte(":"))
		if !ok {
			continue
		}
		value = bytes.TrimSpace(value)
		switch {
		case bytes.EqualFold(name, []byte("Content-Length")):
			if length, err = strconv.Atoi(string(value)); err != nil {
				return 0, err
			}
		case bytes.EqualFold(name, []byte("Connection")):
			closeConn = bytes.EqualFold(value, []byte("close"))
		}
	}
	if length < 0 {
		return 0, errNoLength
	}
	if _, err := c.r.Discard(length); err != nil {
		return 0, err
	}
	if closeConn {
		return status, errClosed
	}
	return status, nil
}

// errClosed marks a response after which the server closes the connection.
var errClosed = errors.New("connection closed by server")

func (c *conn) close() { _ = c.c.Close() }
