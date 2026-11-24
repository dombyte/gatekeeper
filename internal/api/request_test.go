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

func TestNormalizeHost(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Admin.Example.COM":     "admin.example.com",
		"admin.example.com:443": "admin.example.com",
		"admin.example.com.":    "admin.example.com",
		"admin.example.com.:80": "admin.example.com",
		"[2001:db8::1]:8443":    "[2001:db8::1]",
		"192.0.2.1:80":          "192.0.2.1",
		"under_score.test":      "under_score.test",
	} {
		got, ok := normalizeHost(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", ".", "a b.test", "a/b", "a@b.test", "evil.test\x00", string(make([]byte, 300)),
		// An empty label would select *.test for a name no client resolves.
		".test", ".admin.test", "admin..test", "admin.test..", "..",
	} {
		_, ok := normalizeHost(in)
		assert.False(t, ok, "%q", in)
	}
}

func TestNormalizePath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"/admin":                    "/admin",
		"/admin/":                   "/admin",
		"/admin?x=1":                "/admin",
		"/admin//users":             "/admin/users",
		"/admin;jsessionid=1/users": "/admin/users",
		"/admin;x":                  "/admin",
		"/a..b/.c/..d":              "/a..b/.c/..d",
		"/100%25":                   "/100%",
		"/a%23b":                    "/a#b",
		"/a%20b":                    "/a b",
		"/caf%C3%A9":                "/café",
		"/a.b/c d/x.y":              "/a.b/c d/x.y",
		"/":                         "/",
	} {
		got, ok := normalizePath(in, false)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", "admin", "http://evil/admin", "/a%zz", "/a%252e%252e/b", "/a%252F", "/a%255c",
		"/public\\..\\admin", "/a%5Cb", "/a%00b", "/a\nb", "?x", "/a\x7f",
		// Dot segments: a backend that does not resolve them routes the raw path.
		"/public/../admin", "/public/%2e%2e/admin", "/PUBLIC/%2E%2E/admin", "/./admin",
		"/..", "/admin/.", "/public;/../admin", "/admin/..;x/..", "/admin/users/..;/..;/..",
		"/admin/%2e%2e;/..",
		// A raw '#' is never sent by clients; a backend may read it as a path character.
		"/admin#frag", "/public#/../admin",
		// Any encoding left after one decoding.
		"/%2561dmin", "/a%2541",
		// Segments Windows and IIS trim: /admin./x and /admin%20/x are /admin/x there.
		"/admin./users", "/admin%2e/users", "/admin%20/users", "/admin.", "/admin%20",
		"/x/.../admin", "/admin.;x/users",
		// Invalid UTF-8 (overlong encodings that some decoders turn into '.' or '/').
		"/x/%c0%ae%c0%ae/admin", "/x/..%c0%afadmin", "/a%ff",
		// Leading "//" (and its encoded form) is a network-path reference: a URL-parsing
		// backend reads the next segment as a host. Interior "//" is kept (collapsed).
		"//admin//users", "//static/admin", "///static/admin", "/%2fstatic/admin",
		"/%2Fadmin", "//", "//admin;x/users",
	} {
		_, ok := normalizePath(in, false)
		assert.False(t, ok, "%q", in)
	}
	got, ok := normalizePath("/ADMIN/Users", true)
	assert.True(t, ok)
	assert.Equal(t, "/admin/users", got)
}

func TestNormalizeMethod(t *testing.T) {
	t.Parallel()
	got, ok := normalizeMethod("get")
	assert.True(t, ok)
	assert.Equal(t, http.MethodGet, got)
	for _, in := range []string{"", "GE T", "G3T", string(make([]byte, 40))} {
		_, ok := normalizeMethod(in)
		assert.False(t, ok, "%q", in)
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
