// Package iplist builds the IP lists: it parses list text, loads file sources, fetches
// URL sources (size limit, conditional requests, last good copy on disk), refreshes them
// on a schedule, and merges the sources of each list into one bart.Lite table.
package iplist

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/util"
)

// maxLineLength bounds one line of list text.
const maxLineLength = 64 << 10

// maxQuoted bounds a line quoted in an error: the data may be anything a remote server
// sent (an HTML page), and the error is logged on every retry and shown in /debug/state.
const maxQuoted = 64

var (
	// ErrTooLarge is returned for list data over the source's max_size.
	ErrTooLarge = errors.New("iplist: list data exceeds max_size")
	// ErrEmptyList is returned for a URL source without entries.
	ErrEmptyList = errors.New("iplist: no entries")
)

// Parse reads list text from r (at most maxSize bytes) into a new table: one IP address
// or CIDR range per line, '#' and ';' start a comment, blank lines are skipped. IPv4 in
// IPv6 is unmapped. Any other line, also a range with host bits set (a typo or a
// truncated line, e.g. 203.0.113.0/2), is an error naming its number.
func Parse(r io.Reader, maxSize int64) (*bart.Lite, error) {
	limited := &limitReader{r: r, left: maxSize}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxLineLength)
	table := new(bart.Lite)
	for line := 1; sc.Scan(); line++ {
		p, ok, err := parseLine(sc.Bytes())
		if limited.exceeded {
			return nil, ErrTooLarge // the last line may be cut off
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if ok {
			table.Insert(p)
		}
	}
	if limited.exceeded {
		return nil, ErrTooLarge
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return table, nil
}

// parseLine parses one line; ok is false for a blank or comment line.
func parseLine(b []byte) (netip.Prefix, bool, error) {
	if i := bytes.IndexAny(b, "#;"); i >= 0 {
		b = b[:i]
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return netip.Prefix{}, false, nil
	}
	s := string(b)
	p, err := util.ParsePrefix(s)
	if err != nil {
		if errors.Is(err, util.ErrHostBits) {
			return netip.Prefix{}, false, err // names the entry and its network
		}
		if len(s) > maxQuoted {
			s = s[:maxQuoted] + "…"
		}
		return netip.Prefix{}, false, fmt.Errorf("%q is no IP address or CIDR range", s)
	}
	return p, true, nil
}

// limitReader reads at most left bytes and records whether r had more.
type limitReader struct {
	r        io.Reader
	left     int64
	exceeded bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, l.probe()
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if l.left <= 0 && err == nil {
		err = l.probe()
	}
	return n, err
}

// probe reads one more byte once the limit is reached: io.EOF when r ended exactly at
// the limit, ErrTooLarge when it had more.
func (l *limitReader) probe() error {
	var b [1]byte
	n, err := io.ReadFull(l.r, b[:])
	if n > 0 {
		l.exceeded = true
		return ErrTooLarge
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	return io.EOF
}
