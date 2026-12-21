package iplist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

// manualClock is a util.Clock whose After channels fire only when the test calls tick.
type manualClock struct {
	mu      sync.Mutex
	waiting []chan time.Time
	now     time.Time
}

func (c *manualClock) Now() time.Time { return c.now }

func (c *manualClock) After(time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.waiting = append(c.waiting, ch)
	return ch
}

// tick fires every pending After once a refresher is waiting.
func (c *manualClock) tick(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.waiting) > 0
	}, time.Second, time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ch := range c.waiting {
		ch <- c.now
	}
	c.waiting = nil
}

// feed is a test server for a URL source.
type feed struct {
	mu      sync.Mutex
	body    string
	etag    string
	status  int
	hits    atomic.Int32
	headers http.Header
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headers = r.Header.Clone()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if f.etag != "" && r.Header.Get("If-None-Match") == f.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", f.etag)
	_, _ = w.Write([]byte(f.body))
}

func (f *feed) set(body, etag string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body, f.etag, f.status = body, etag, status
}

func newRegistry(t *testing.T, client Doer, clock *manualClock, s Settings) *Registry {
	t.Helper()
	if clock == nil {
		clock = &manualClock{}
	}
	r, err := NewRegistry(s, Deps{Client: client, Clock: clock, Log: zerolog.Nop()})
	require.NoError(t, err)
	t.Cleanup(r.Close)
	return r
}

func contains(l *List, ip string) bool { return l.Table.Contains(netip.MustParseAddr(ip)) }

func TestRegistry_FileSource(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "a.txt")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.0/24\n10.0.1.0/24\n"), 0o600))
	r := newRegistry(t, http.DefaultClient, nil, Settings{})
	specs := []ListSpec{{Name: "a", Sources: []SourceSpec{{File: path, MaxSize: 1 << 20}}}}

	lists, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	first := lists["a"]
	assert.True(t, contains(first, "10.0.1.9"))
	assert.Equal(t, 1, first.Table.Size(), "adjacent ranges are aggregated")
	assert.True(t, first.Sources[0].Up)

	again, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.Same(t, first.Table, again["a"].Table, "an unchanged file is not parsed again")

	require.NoError(t, os.WriteFile(path, []byte("192.0.2.1\n"), 0o600))
	require.NoError(t, os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)))
	changed, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.True(t, contains(changed["a"], "192.0.2.1"))
	assert.False(t, contains(changed["a"], "10.0.0.1"))

	require.NoError(t, os.WriteFile(path, []byte("garbage\n"), 0o600))
	require.NoError(t, os.Chtimes(path, time.Now(), time.Now().Add(2*time.Hour)))
	_, err = r.Build(context.Background(), specs)
	require.ErrorContains(t, err, `list "a": `+path+`: line 1`)
	st := r.Statuses(specs)["a"][0]
	assert.False(t, st.Up)
	assert.Equal(t, uint64(1), st.Errors)
}

func TestRegistry_FileEmptiedKeepsLastGood(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "block.txt")
	require.NoError(t, os.WriteFile(path, []byte("198.51.100.0/24\n"), 0o600))
	r := newRegistry(t, http.DefaultClient, nil, Settings{})
	specs := []ListSpec{{Name: "block", Sources: []SourceSpec{{File: path, MaxSize: 1 << 20}}}}

	first, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	require.True(t, contains(first["block"], "198.51.100.9"))

	// The file is truncated (an in-place rewrite caught mid-write). The list must keep
	// its entries, not open: the reload succeeds using the last good table.
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)))
	kept, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.True(t, contains(kept["block"], "198.51.100.9"), "blocked address still blocked")
	st := r.Statuses(specs)["block"][0]
	assert.False(t, st.Up)
	assert.Equal(t, uint64(1), st.Errors)

	// Once the file has entries again, they are applied.
	require.NoError(t, os.WriteFile(path, []byte("203.0.113.0/24\n"), 0o600))
	require.NoError(t, os.Chtimes(path, time.Now(), time.Now().Add(2*time.Hour)))
	back, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.True(t, contains(back["block"], "203.0.113.9"))
	assert.False(t, contains(back["block"], "198.51.100.9"))
}

func TestRegistry_InitiallyEmptyFileAllowed(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "list.txt")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	r := newRegistry(t, http.DefaultClient, nil, Settings{})
	specs := []ListSpec{{Name: "a", Sources: []SourceSpec{{File: path, MaxSize: 1 << 20}}}}
	lists, err := r.Build(context.Background(), specs)
	require.NoError(t, err, "a file that was always empty is allowed")
	assert.Equal(t, 0, lists["a"].Table.Size())
	assert.True(t, lists["a"].Sources[0].Up)
}

func TestRegistry_FileErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	big := filepath.Join(dir, "big.txt")
	require.NoError(t, os.WriteFile(big, []byte("10.0.0.1\n10.0.0.2\n"), 0o600))
	r := newRegistry(t, http.DefaultClient, nil, Settings{})
	_, err := r.Build(context.Background(), []ListSpec{{
		Name:    "a",
		Sources: []SourceSpec{{File: filepath.Join(dir, "none"), MaxSize: 10}},
	}})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = r.Build(context.Background(), []ListSpec{{
		Name:    "a",
		Sources: []SourceSpec{{File: big, MaxSize: 10}},
	}})
	require.ErrorIs(t, err, ErrTooLarge)
}

func TestRegistry_URLSourceAndCache(t *testing.T) {
	t.Parallel()
	f := &feed{body: "198.51.100.0/24\n", etag: `"v1"`}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	cacheDir := t.TempDir()
	spec := []ListSpec{{Name: "feed", Sources: []SourceSpec{{
		URL: srv.URL + "/list?token=secret", MaxSize: 1 << 20, Refresh: time.Hour,
		Timeout: 5 * time.Second, Headers: map[string]string{"Authorization": "Bearer x"},
	}}}}

	r := newRegistry(t, srv.Client(), nil, Settings{CacheDir: cacheDir, NoRefresh: true})
	lists, err := r.Build(context.Background(), spec)
	require.NoError(t, err)
	assert.True(t, contains(lists["feed"], "198.51.100.7"))
	st := lists["feed"].Sources[0]
	assert.Equal(t, srv.URL+"/list", st.Location, "query is redacted")
	assert.Equal(t, "Bearer x", f.headers.Get("Authorization"))
	assert.Equal(t, userAgent, f.headers.Get("User-Agent"))

	// A new process with the feed down starts from the cache.
	f.set("", "", http.StatusInternalServerError)
	r2 := newRegistry(t, srv.Client(), nil, Settings{CacheDir: cacheDir, NoRefresh: true})
	lists, err = r2.Build(context.Background(), spec)
	require.NoError(t, err)
	assert.True(t, contains(lists["feed"], "198.51.100.7"))
	assert.False(t, lists["feed"].Sources[0].Up)

	// The cache sends its validators: 304 keeps the cached copy.
	f.set("198.51.100.0/24\n", `"v1"`, 0)
	r3 := newRegistry(t, srv.Client(), nil, Settings{CacheDir: cacheDir, NoRefresh: true})
	lists, err = r3.Build(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, `"v1"`, f.headers.Get("If-None-Match"))
	assert.True(t, lists["feed"].Sources[0].Up)
	assert.True(t, contains(lists["feed"], "198.51.100.7"))
}

// A cached copy without entries (emptied by a disk incident) must not turn the list into
// an empty one while the feed is down: the build fails, as without a cache.
func TestRegistry_EmptyCacheIsNoCache(t *testing.T) {
	t.Parallel()
	f := &feed{status: http.StatusInternalServerError}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	cacheDir := t.TempDir()
	c := &cache{dir: cacheDir}
	require.NoError(t, c.store(srv.URL, "", nil, cacheMeta{}))
	_, _, err := c.load(srv.URL, "", 1<<20)
	require.ErrorIs(t, err, ErrEmptyList)

	r := newRegistry(t, srv.Client(), nil, Settings{CacheDir: cacheDir, NoRefresh: true})
	_, err = r.Build(context.Background(), []ListSpec{{Name: "x", Sources: []SourceSpec{{
		URL: srv.URL, MaxSize: 1 << 20, Refresh: time.Hour, Timeout: time.Second,
	}}}})
	require.ErrorIs(t, err, ErrNoData)
}

func TestRegistry_URLFailures(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		body   string
		status int
		max    int64
		want   string
	}{
		"empty":     {body: "# nothing\n", want: "no entries"},
		"status":    {status: http.StatusNotFound, want: "404"},
		"too large": {body: "10.0.0.1\n10.0.0.2\n", max: 12, want: "exceeds max_size"},
		"garbage":   {body: "<html>", want: "line 1"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &feed{body: tt.body, status: tt.status}
			srv := httptest.NewTLSServer(f)
			t.Cleanup(srv.Close)
			if tt.max == 0 {
				tt.max = 1 << 20
			}
			r := newRegistry(t, srv.Client(), nil, Settings{CacheDir: t.TempDir(), NoRefresh: true})
			_, err := r.Build(context.Background(), []ListSpec{{Name: "x", Sources: []SourceSpec{{
				URL: srv.URL, MaxSize: tt.max, Refresh: time.Hour, Timeout: time.Second,
			}}}})
			require.ErrorIs(t, err, ErrNoData)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestRegistry_RefresherAndMerge(t *testing.T) {
	t.Parallel()
	f := &feed{body: "203.0.113.0/24\n", etag: `"1"`}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "local.txt")
	require.NoError(t, os.WriteFile(path, []byte("192.0.2.0/24\n"), 0o600))
	clock := &manualClock{}
	r := newRegistry(t, srv.Client(), clock, Settings{CacheDir: t.TempDir()})
	specs := []ListSpec{{Name: "m", Sources: []SourceSpec{
		{File: path, MaxSize: 1 << 20},
		{URL: srv.URL, MaxSize: 1 << 20, Refresh: time.Hour, Timeout: time.Second},
	}}}
	lists, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	merged := lists["m"]
	assert.True(t, contains(merged, "192.0.2.1"))
	assert.True(t, contains(merged, "203.0.113.1"))
	again, err := r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.Same(t, merged.Table, again["m"].Table, "an unchanged merge is reused")

	// Unchanged data (304): an update without new data.
	clock.tick(t)
	<-r.Updates()
	assert.False(t, r.DataChanged())

	f.set("203.0.114.0/24\n", `"2"`, 0)
	clock.tick(t)
	<-r.Updates()
	assert.True(t, r.DataChanged())
	lists, err = r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.True(t, contains(lists["m"], "203.0.114.1"))
	assert.False(t, contains(lists["m"], "203.0.113.1"))

	// A failing feed keeps the last good data.
	f.set("", "", http.StatusBadGateway)
	clock.tick(t)
	<-r.Updates()
	assert.False(t, r.DataChanged())
	st := r.Statuses(specs)["m"][1]
	assert.False(t, st.Up)
	assert.Contains(t, st.LastError, "502")
	lists, err = r.Build(context.Background(), specs)
	require.NoError(t, err)
	assert.True(t, contains(lists["m"], "203.0.114.1"))

	// A kick fetches at once.
	f.set("203.0.115.0/24\n", `"3"`, 0)
	r.RefreshAll()
	<-r.Updates()
	assert.True(t, r.DataChanged())

	// Removing the source stops its refresher, but only once the build is committed:
	// until then a failed reload still needs it.
	_, err = r.Build(context.Background(), specs[:0])
	require.NoError(t, err)
	assert.Len(t, r.urls, 1)
	r.Commit()
	assert.Empty(t, r.urls)
}

func TestRegistry_FailedBuildKeepsRunningSources(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(&feed{body: "203.0.113.0/24\n"})
	t.Cleanup(srv.Close)
	r := newRegistry(t, srv.Client(), &manualClock{}, Settings{})
	url := SourceSpec{URL: srv.URL, MaxSize: 1 << 20, Refresh: time.Hour, Timeout: time.Second}
	_, err := r.Build(context.Background(), []ListSpec{{Name: "a", Sources: []SourceSpec{url}}})
	require.NoError(t, err)
	r.Commit()

	// The next build fails: nothing is pruned, and Commit keeps the last good usage.
	_, err = r.Build(context.Background(), []ListSpec{{Name: "b", Sources: []SourceSpec{
		{File: filepath.Join(t.TempDir(), "missing.txt"), MaxSize: 1},
	}}})
	require.Error(t, err)
	r.Commit()
	assert.Len(t, r.urls, 1)
}

func TestRetryDelay(t *testing.T) {
	t.Parallel()
	assert.Equal(t, time.Hour, retryDelay(time.Hour, 0))
	assert.Equal(t, time.Minute, retryDelay(time.Hour, 1))
	assert.Equal(t, 4*time.Minute, retryDelay(time.Hour, 3))
	assert.Equal(t, time.Hour, retryDelay(time.Hour, 50))
}

func TestCheckRedirect(t *testing.T) {
	t.Parallel()
	https, _ := http.NewRequest(http.MethodGet, "https://a/x", http.NoBody)
	plain, _ := http.NewRequest(http.MethodGet, "http://a/x", http.NoBody)
	require.NoError(t, checkRedirect(https, nil))
	require.ErrorIs(t, checkRedirect(plain, nil), errDowngrade)
	require.ErrorIs(t, checkRedirect(https, make([]*http.Request, 3)), errTooManyRedirects)
	assert.NotNil(t, NewClient())
}

func TestCheckRedirect_OtherHostGetsNoSourceHeaders(t *testing.T) {
	t.Parallel()
	first, _ := http.NewRequest(http.MethodGet, "https://feed.test/l", http.NoBody)
	header := func() http.Header {
		return http.Header{
			"X-Api-Key": {"secret"}, "User-Agent": {"gk"}, "If-None-Match": {`"1"`},
		}
	}
	same, _ := http.NewRequest(http.MethodGet, "https://feed.test/other", http.NoBody)
	same.Header = header()
	require.NoError(t, checkRedirect(same, []*http.Request{first}))
	assert.Equal(t, "secret", same.Header.Get("X-Api-Key"), "same host keeps the headers")

	other, _ := http.NewRequest(http.MethodGet, "https://cdn.test/l", http.NoBody)
	other.Header = header()
	require.NoError(t, checkRedirect(other, []*http.Request{first}))
	assert.Empty(t, other.Header.Get("X-Api-Key"))
	assert.Equal(t, "gk", other.Header.Get("User-Agent"))
	assert.Equal(t, `"1"`, other.Header.Get("If-None-Match"))
}

func TestRedact(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "https://h/p", Redact("https://user:pw@h/p?token=1#f"))
	assert.Equal(t, "invalid URL", Redact("https://h/%zz"))
}

func TestNewRegistry_MissingDependency(t *testing.T) {
	t.Parallel()
	_, err := NewRegistry(Settings{}, Deps{Clock: clocktest.New(time.Now())})
	require.ErrorIs(t, err, ErrMissingDependency)
}
