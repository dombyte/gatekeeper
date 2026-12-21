package iplist

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedact_PathKeys(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://h/feed/a1b2c3d4e5f6a7b8c9d0/ips": "https://h/feed/REDACTED/ips",
		"https://h/firehol/blocklist-ipsets/master/firehol_level1.netset": "https://h/firehol/" +
			"blocklist-ipsets/master/firehol_level1.netset",
		"https://h/lists/allthelettersnodigitsatall": "https://h/lists/allthelettersnodigitsatall",
	} {
		assert.Equal(t, want, Redact(in))
	}
}

// A server without validators sends the same list again: that is no change, so nothing
// is rebuilt.
func TestURLSource_SameBodyIsUnchanged(t *testing.T) {
	t.Parallel()
	f := &feed{body: "10.0.0.0/25\n10.0.0.128/25\n"}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	u, err := newURLSource(URLSettings{URL: srv.URL, MaxSize: 1 << 20, Timeout: time.Minute},
		srv.Client(), nil)
	require.NoError(t, err)
	fetch := func() bool {
		changed, err := u.fetch(context.Background())
		require.NoError(t, err)
		return changed
	}
	assert.True(t, fetch())
	assert.False(t, fetch())
	f.set("10.0.0.0/24\n", "", 0)
	assert.False(t, fetch(), "the same addresses written differently")
	f.set("10.0.1.0/24\n", "", 0)
	assert.True(t, fetch())
}

// Every set of headers has its own copy; one from before that is used until a new one is
// stored.
func TestCache_PerHeaders(t *testing.T) {
	t.Parallel()
	c := &cache{dir: t.TempDir()}
	allow, block := headerHash(map[string]string{"X-Feed": "allow"}),
		headerHash(map[string]string{"X-Feed": "block"})
	entry := func(headers string) string {
		table, _, err := c.load("u", headers, 1<<20)
		if err != nil {
			return err.Error()
		}
		return strconv.FormatBool(table.Contains(netip.MustParseAddr("10.0.0.1")))
	}
	require.NoError(t, c.store("u", allow, []byte("10.0.0.1\n"), cacheMeta{}))
	assert.Equal(t, "true", entry(allow))
	assert.Equal(t, errNoCache.Error(), entry(block))
	assert.Equal(t, errNoCache.Error(), entry(""))
	require.NoError(t, c.store("u", "", []byte("10.0.0.2\n"), cacheMeta{}))
	assert.Equal(t, errNoCache.Error(), entry(block), "not the copy without headers")

	// A copy written by an older version: no "keyed" in its metadata.
	data, meta := c.paths("u", "")
	require.NoError(t, os.WriteFile(data, []byte("10.0.0.1\n"), 0o600))
	require.NoError(t, os.WriteFile(meta, []byte(`{"url":"u","etag":"e"}`), 0o600))
	assert.Equal(t, "true", entry(block))
	require.NoError(t, c.store("u", block, []byte("10.0.0.2\n"), cacheMeta{}))
	assert.NoFileExists(t, data)
	assert.Equal(t, "false", entry(block))
}
