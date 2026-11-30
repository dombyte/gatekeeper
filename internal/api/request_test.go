package api

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
)

func trustedTable(prefixes ...string) *bart.Lite {
	t := new(bart.Lite)
	for _, p := range prefixes {
		t.Insert(netip.MustParsePrefix(p))
	}
	return t
}

func TestClientIP(t *testing.T) {
	t.Parallel()
	trusted := trustedTable("10.0.0.0/8", "fd00::/8")
	tests := []struct {
		name   string
		values []string
		want   string
	}{
		{"single", []string{"192.0.2.1"}, "192.0.2.1"},
		{"spoofed leftmost ignored", []string{"1.1.1.1, 192.0.2.1"}, "192.0.2.1"},
		{"proxies skipped", []string{"192.0.2.1, 10.0.0.2, 10.0.0.3"}, "192.0.2.1"},
		{"several header lines", []string{"6.6.6.6", "192.0.2.1, 10.0.0.2"}, "192.0.2.1"},
		{"last line wins", []string{"192.0.2.1", "198.51.100.1"}, "198.51.100.1"},
		// Only proxies: the proxy did not name the client (it saw only a CDN). A proxy's
		// address is never decided as a client's.
		{"all trusted", []string{"10.0.0.1, 10.0.0.2"}, ""},
		{"only a trusted proxy", []string{"10.0.0.1"}, ""},
		{"mapped", []string{"::ffff:192.0.2.1"}, "192.0.2.1"},
		{"ipv6", []string{"2001:db8::1, fd00::1"}, "2001:db8::1"},
		{"with port", []string{"192.0.2.1:4711"}, "192.0.2.1"},
		{"v6 with port", []string{"[2001:db8::1]:443"}, "2001:db8::1"},
		{"spaces", []string{"  192.0.2.1  ,10.0.0.1"}, "192.0.2.1"},
		{"garbage", []string{"192.0.2.1, nonsense"}, ""},
		{"empty entry", []string{"192.0.2.1,,10.0.0.1"}, ""},
		{"empty", []string{""}, ""},
		{"zone", []string{"fe80::1%eth0"}, ""},
		{"missing", nil, ""},
		{"garbage behind client is ignored", []string{"junk, 192.0.2.1"}, "192.0.2.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ip, ok := clientIP(tt.values, trusted)
			if tt.want == "" {
				assert.False(t, ok)
				return
			}
			assert.True(t, ok)
			assert.Equal(t, netip.MustParseAddr(tt.want), ip)
		})
	}
}

func TestPeerAddr(t *testing.T) {
	t.Parallel()
	ip, ok := peerAddr(&http.Request{RemoteAddr: "[::ffff:10.0.0.1]:5555"})
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("10.0.0.1"), ip)
	_, ok = peerAddr(&http.Request{RemoteAddr: "@"})
	assert.False(t, ok)
}

func TestFormatIP(t *testing.T) {
	t.Parallel()
	v4, v6 := netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("2001:db8:1:2:3::4")
	assert.Equal(t, "192.0.2.77", formatIP(v4, IPFull))
	assert.Equal(t, "192.0.2.0", formatIP(v4, IPTruncate))
	assert.Equal(t, "2001:db8:1::", formatIP(v6, IPTruncate))
	assert.Empty(t, formatIP(v4, IPNone))
	assert.Equal(t, "invalid", formatIP(netip.Addr{}, IPFull))
}
