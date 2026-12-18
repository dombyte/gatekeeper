package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
	"github.com/dombyte/gatekeeper/internal/watch"
)

// Bounds of waiting for a started application.
const (
	waitFor = 5 * time.Second
	tick    = 10 * time.Millisecond
)

// scrape returns the metrics of a.
func scrape(a *App) string {
	w := httptest.NewRecorder()
	a.metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	return w.Body.String()
}

// rewrite replaces the content of the file name next to the main file path.
func rewrite(t *testing.T, path, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(path), name), []byte(content), 0o600))
}

// A list change applies to the running configuration; that must not report the rejected one
// on disk as fine.
func TestApp_RejectedConfigStaysFailed(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	rewrite(t, path, "policies/policies.yaml", "bogus: 1\n")
	require.Error(t, a.reload(ctx, "config", watch.KindConfig))

	require.ErrorContains(t, a.reload(ctx, "list", watch.KindList), "bogus")
	last := a.DebugState().(*debugState).LastReload
	assert.False(t, last.OK)
	assert.Contains(t, last.Error, "bogus")
	assert.Contains(t, scrape(a), "gatekeeper_last_reload_successful 0")

	rewrite(t, path, "policies/policies.yaml", "policies: {admin: [{allow: always}]}\n")
	require.NoError(t, a.reload(ctx, "config", watch.KindConfig))
	assert.True(t, a.DebugState().(*debugState).LastReload.OK)
	assert.Contains(t, scrape(a), "gatekeeper_last_reload_successful 1")
}

// The files only a rejected configuration has are watched as configuration, also after
// later reloads, until a configuration is applied.
func TestApp_RejectedConfigFilesPending(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	late := filepath.Join(filepath.Dir(path), "late.txt")
	rewrite(t, path, "policies/policies.yaml", `lists: {late: [{file: ../late.txt}]}
policies: {admin: [{allow: {list: late}}]}
`)
	require.Error(t, a.reload(ctx, "config", watch.KindConfig))
	want := []watch.Path{{Name: late, Kind: watch.KindConfig}}
	assert.Equal(t, want, a.pending)
	require.Error(t, a.reload(ctx, "geoip", watch.KindGeoIP))
	assert.Equal(t, want, a.pending)

	rewrite(t, path, "late.txt", "192.0.2.10\n")
	require.NoError(t, a.reload(ctx, "config", watch.KindConfig))
	assert.Empty(t, a.pending)
}

// A burst with a list change and a rejected configuration (a ConfigMap swap) must still
// apply the list to the running configuration: a blocklist would stay open otherwise.
func TestApp_RejectedConfigDoesNotBlockLists(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	rewrite(t, path, "policies/policies.yaml", "bogus: 1\n")
	require.Error(t, a.reload(ctx, "config", watch.KindConfig))

	rewrite(t, path, "admins.txt", "192.0.2.10\n192.0.2.11\n")
	require.Error(t, a.reload(ctx, "config", watch.KindConfig|watch.KindList))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.11", "admin"))
	assert.False(t, a.DebugState().(*debugState).LastReload.OK)
}

// A manual reload applies changed lists too while the disk is rejected: the watcher may
// have missed the change.
func TestApp_RejectedConfigManualReloadAppliesLists(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	rewrite(t, path, "policies/policies.yaml", "bogus: 1\n")
	for i, admins := range []string{"192.0.2.11\n", "192.0.2.12\n"} {
		rewrite(t, path, "admins.txt", admins)
		require.Error(t, a.reload(ctx, "manual", watch.AllKinds))
		assert.Equal(t, http.StatusOK, verify(a, admins[:len(admins)-1], "admin"), i)
		assert.False(t, a.DebugState().(*debugState).LastReload.OK)
	}
}

// The fix of a file that the running configuration uses too applies the rejected one.
func TestApp_RejectedConfigRetriedOnListChange(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	rewrite(t, path, "admins.txt", "not an ip\n")
	require.Error(t, a.reload(ctx, "manual", watch.KindConfig))

	rewrite(t, path, "admins.txt", "192.0.2.11\n")
	require.NoError(t, a.reload(ctx, "list", watch.KindList))
	assert.True(t, a.DebugState().(*debugState).LastReload.OK)
	assert.Contains(t, scrape(a), "gatekeeper_last_reload_successful 1")
}

func TestApp_ReloadWhileStopping(t *testing.T) {
	t.Parallel()
	a := newApp(t, setup(t, "127.0.0.1:0", "127.0.0.1:0"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, a.reloader(ctx, nil))
	require.ErrorIs(t, a.Reload(context.Background()), errStopping)
}

// A broken edit leaves the running instance serving, so it stays healthy.
func TestHealthcheck_BrokenConfig(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	admin := ln.Addr().String()
	require.NoError(t, ln.Close())
	path := setup(t, "127.0.0.1:0", admin)
	a := newApp(t, path)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	rewrite(t, path, "policies/policies.yaml", "bogus: 1\n")
	rewrite(t, path, "config.yaml", "admin: {listen: "+admin+"}\nbogus: ${UNSET}\n")
	require.Eventually(t, func() bool {
		return Healthcheck(ctx, options(path, io.Discard)) == nil
	}, waitFor, tick)
}

// A rejected configuration whose URL list had no data is tried again, later each time.
func TestApp_RetryForURLWithoutData(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	clock := clocktest.New(time.Unix(0, 0))
	a.clock = clock
	ctx := context.Background()
	rewrite(t, path, "policies/policies.yaml", `lists: {u: [{url: "https://127.0.0.1:1/x"}]}
policies: {admin: [{allow: {list: u}}]}
`)
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		require.ErrorIs(t, a.reload(ctx, "config", watch.KindConfig), iplist.ErrNoData)
		assert.Equal(t, want, a.retryDelay)
	}

	// The retry reads the configuration again: here it is fine by then.
	rewrite(t, path, "policies/policies.yaml", "policies: {admin: [{allow: always}]}\n")
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.reloader(runCtx, nil) }()
	require.Eventually(t, func() bool {
		return verify(a, "192.0.2.99", "admin") == http.StatusOK
	}, waitFor, tick)
	cancel()
	require.NoError(t, <-done)
	assert.Nil(t, a.retry)
}

// A missing template or source path of a rejected configuration is watched.
func TestApp_RejectedConfigWatchesMissingPaths(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	rewrite(t, path, "config.yaml", `version: 1
trusted_proxies: [127.0.0.1]
sources: [{path: later}]
response: {deny_page: {template: page.html}}
`)
	require.Error(t, a.reload(context.Background(), "config", watch.KindConfig))
	dir := filepath.Dir(path)
	assert.Contains(t, a.pending, watch.Path{
		Name: filepath.Join(dir, "later"), Kind: watch.KindConfig, Dir: true,
	})
	assert.Contains(t, a.pending, watch.Path{
		Name: filepath.Join(dir, "page.html"), Kind: watch.KindConfig,
	})
}
