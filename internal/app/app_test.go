package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/geoip/geoiptest"
)

// freePort returns a TCP address on loopback that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

// setup writes a configuration with an admin list, a GeoIP country database and two
// routes, and returns the main file.
func setup(t *testing.T, public, admin string) string {
	t.Helper()
	dir := t.TempDir()
	geo := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE"}, {CIDR: "198.51.100.0/24", Country: "US"},
	})
	files := map[string]string{
		"config.yaml": fmt.Sprintf(`version: 1
server: {listen: %q}
admin: {listen: %q}
cache_dir: %s
trusted_proxies: [127.0.0.1]
geoip: {country: %s}
sources: [{path: policies}]
`, public, admin, filepath.Join(dir, "cache"), geo),
		"admins.txt": "192.0.2.10\n",
		"policies/routes.yaml": `lists:
  admins: [{file: ../admins.txt}]
routes:
  - name: admin
    host: admin.test
    rules: [{name: admins, allow: {list: admins}}]
  - name: open
    host: "*"
    rules: [{name: de, allow: {country: [DE]}}]
`,
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return filepath.Join(dir, "config.yaml")
}

func options(path string, log io.Writer) Options {
	return Options{ConfigPath: path, Stdout: log, Getenv: func(string) string { return "" }}
}

func newApp(t *testing.T, path string) *App {
	t.Helper()
	a, err := New(options(path, io.Discard))
	require.NoError(t, err)
	t.Cleanup(a.close)
	return a
}

// verify sends a forwarded request through the public handler.
func verify(a *App, ip, host string) int {
	r := httptest.NewRequest(http.MethodGet, "/verify", http.NoBody)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", ip)
	r.Header.Set("X-Forwarded-Host", host)
	r.Header.Set("X-Forwarded-Uri", "/")
	r.Header.Set("X-Forwarded-Method", "GET")
	w := httptest.NewRecorder()
	a.public.Handler.ServeHTTP(w, r)
	return w.Code
}

func TestApp_StartupAndVerify(t *testing.T) {
	t.Parallel()
	a := newApp(t, setup(t, "127.0.0.1:0", "127.0.0.1:0"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.10", "admin.test"))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.11", "admin.test"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.11", "other.test"))
	assert.Equal(t, http.StatusForbidden, verify(a, "198.51.100.1", "other.test"))

	raw, err := json.Marshal(a.DebugState())
	require.NoError(t, err)
	var d debugState
	require.NoError(t, json.Unmarshal(raw, &d))
	assert.Len(t, d.Routes, 2)
	assert.Len(t, d.Files, 2)
	assert.Equal(t, "admins", d.Lists[0].Name)
	assert.Equal(t, 1, d.Lists[0].Entries4)
	assert.Equal(t, "country", d.GeoIP[0].Kind)
	assert.True(t, d.LastReload.OK)
	assert.Equal(t, "startup", d.LastReload.Trigger)
}

func TestApp_ReloadKeepsStateOnError(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	a := newApp(t, path)
	ctx := context.Background()
	before := a.Current()

	routes := filepath.Join(filepath.Dir(path), "policies", "routes.yaml")
	require.NoError(t, os.WriteFile(routes, []byte("routes: [{name: x, rules: [{allow: {list: nope}}]}]\n"), 0o600))
	require.Error(t, a.reload(ctx, "config", true))
	assert.Same(t, before, a.Current(), "a failed reload keeps the state")
	assert.False(t, a.DebugState().(*debugState).LastReload.OK)

	admins := filepath.Join(filepath.Dir(path), "admins.txt")
	require.NoError(t, os.WriteFile(admins, []byte("not an ip\n"), 0o600))
	require.NoError(t, os.Chtimes(admins, time.Now(), time.Now().Add(time.Hour)))
	require.Error(t, a.reload(ctx, "list", false), "a broken list fails the reload")
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.10", "admin.test"))

	require.NoError(t, os.WriteFile(admins, []byte("192.0.2.11\n"), 0o600))
	require.NoError(t, os.Chtimes(admins, time.Now(), time.Now().Add(2*time.Hour)))
	require.NoError(t, os.WriteFile(routes, []byte(`lists: {admins: [{file: ../admins.txt}]}
routes: [{name: admin, host: admin.test, rules: [{allow: {list: admins}}]}]
`), 0o600))
	require.NoError(t, a.reload(ctx, "config", true))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.10", "admin.test"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.11", "admin.test"))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.11", "other.test"), "no route")
}

func TestApp_RunReloadAndShutdown(t *testing.T) {
	t.Parallel()
	public, admin := freePort(t), freePort(t)
	path := setup(t, public, admin)
	var log bytes.Buffer
	a, err := New(options(path, &log))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	require.Eventually(t, func() bool {
		return Healthcheck(context.Background(), options(path, io.Discard)) == nil
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, a.Reload(context.Background()))
	resp, err := http.Post("http://"+admin+"/reload", "application/json", http.NoBody)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(ShutdownTimeout):
		t.Fatal("Run did not return")
	}
	assert.Contains(t, log.String(), `"trigger":"manual"`)
	assert.Contains(t, log.String(), "shutting down")
}

func TestApp_ListenError(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	a, err := New(options(setup(t, ln.Addr().String(), "127.0.0.1:0"), io.Discard))
	require.NoError(t, err)
	err = a.Run(context.Background())
	require.ErrorContains(t, err, "listen")
}

func TestNew_Errors(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	require.NoError(t, os.Remove(filepath.Join(filepath.Dir(path), "admins.txt")))
	_, err := New(options(path, io.Discard))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = New(options(filepath.Join(t.TempDir(), "none.yaml"), io.Discard))
	require.Error(t, err)
}

func TestValidateAndCheck(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	r, err := Validate(options(path, io.Discard))
	require.NoError(t, err)
	assert.Len(t, r.Policy.Routes(), 2)
	assert.Equal(t, 1, r.Lists["admins"].Table.Size())
	assert.Len(t, r.GeoIP, 1)

	out, err := Check(context.Background(), options(path, io.Discard),
		&api.CheckRequest{IP: "192.0.2.11", Host: "other.test"})
	require.NoError(t, err)
	assert.Equal(t, api.CheckResponse{
		Allowed: true, Reason: "rule", Route: "open", Rule: "de",
		Geo: out.Geo,
	}, out)
	assert.Equal(t, "DE", out.Geo.Country)
	_, err = Check(context.Background(), options(path, io.Discard), &api.CheckRequest{IP: "x"})
	require.Error(t, err)
}

func TestHealthcheck_Down(t *testing.T) {
	t.Parallel()
	err := Healthcheck(context.Background(), options(setup(t, "127.0.0.1:0", freePort(t)),
		io.Discard))
	require.Error(t, err)
}

func TestIsLoopback(t *testing.T) {
	t.Parallel()
	for listen, want := range map[string]bool{
		"127.0.0.1:9090": true, "[::1]:9090": true, "localhost:9090": true,
		":9090": false, "0.0.0.0:9090": false, "10.0.0.1:9090": false, "bad": false,
	} {
		assert.Equal(t, want, isLoopback(listen), listen)
	}
}
