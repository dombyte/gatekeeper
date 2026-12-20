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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/geoip/geoiptest"
	"github.com/dombyte/gatekeeper/internal/watch"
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
// policies, and returns the main file.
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
		"policies/policies.yaml": `lists:
  admins: [{file: ../admins.txt}]
policies:
  admin: [{name: admins, allow: {list: admins}}]
  open: [{name: de, allow: {country: [DE]}}]
`,
		// The hash of "app-token", upper case: config accepts both cases.
		"policies/clients.yaml": "clients:\n  app: {token: 7F14C33DFE13AC4AF4884E14DA5760F9B930205AA8055478C3E74296470D71AF, policies: [admin]}\n",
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
	a, err := New(context.Background(), options(path, io.Discard))
	require.NoError(t, err)
	t.Cleanup(a.close)
	return a
}

// verify sends a forwarded request for policy name through the public handler.
func verify(a *App, ip, name string) int {
	r := httptest.NewRequest(http.MethodGet, "/verify/"+name, http.NoBody)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", ip)
	w := httptest.NewRecorder()
	a.public.Handler.ServeHTTP(w, r)
	return w.Code
}

// decide asks /decide/<name> as the client with token for ip.
func decide(a *App, token, ip, name string) int {
	r := httptest.NewRequest(http.MethodPost, "/decide/"+name,
		strings.NewReader(`{"ip":"`+ip+`"}`))
	r.RemoteAddr = "192.0.2.200:1234"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.public.Handler.ServeHTTP(w, r)
	return w.Code
}

func TestApp_Decide(t *testing.T) {
	t.Parallel()
	a := newApp(t, setup(t, "127.0.0.1:0", "127.0.0.1:0"))
	assert.Equal(t, http.StatusOK, decide(a, "app-token", "192.0.2.10", "admin"))
	assert.Equal(t, http.StatusForbidden, decide(a, "app-token", "192.0.2.11", "admin"))
	assert.Equal(t, http.StatusForbidden, decide(a, "app-token", "192.0.2.11", "open"))
	assert.Equal(t, http.StatusUnauthorized, decide(a, "other", "192.0.2.10", "admin"))
}

func TestApp_StartupAndVerify(t *testing.T) {
	t.Parallel()
	a := newApp(t, setup(t, "127.0.0.1:0", "127.0.0.1:0"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.10", "admin"))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.11", "admin"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.11", "open"))
	assert.Equal(t, http.StatusForbidden, verify(a, "198.51.100.1", "open"))

	raw, err := json.Marshal(a.DebugState())
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"last_success":`, "snake_case like the rest of the state")
	assert.NotContains(t, string(raw), `"LastSuccess":`)
	var d debugState
	require.NoError(t, json.Unmarshal(raw, &d))
	assert.Len(t, d.Policies, 2)
	assert.Len(t, d.Files, 3)
	assert.Equal(t, []debugClient{{Name: "app", Policies: []string{"admin"}}}, d.Clients)
	assert.NotContains(t, string(raw), "token")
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

	policies := filepath.Join(filepath.Dir(path), "policies", "policies.yaml")
	require.NoError(t, os.WriteFile(policies, []byte("policies: {x: [{allow: {list: nope}}]}\n"), 0o600))
	require.Error(t, a.reload(ctx, "config", watch.KindConfig))
	assert.Same(t, before, a.Current(), "a failed reload keeps the state")
	assert.False(t, a.DebugState().(*debugState).LastReload.OK)

	admins := filepath.Join(filepath.Dir(path), "admins.txt")
	require.NoError(t, os.WriteFile(admins, []byte("not an ip\n"), 0o600))
	require.NoError(t, os.Chtimes(admins, time.Now(), time.Now().Add(time.Hour)))
	require.Error(t, a.reload(ctx, "list", watch.KindList), "a broken list fails the reload")
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.10", "admin"))

	require.NoError(t, os.WriteFile(admins, []byte("192.0.2.11\n"), 0o600))
	require.NoError(t, os.Chtimes(admins, time.Now(), time.Now().Add(2*time.Hour)))
	require.NoError(t, os.WriteFile(policies, []byte(`lists: {admins: [{file: ../admins.txt}]}
policies: {admin: [{allow: {list: admins}}]}
`), 0o600))
	require.NoError(t, a.reload(ctx, "config", watch.KindConfig))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.10", "admin"))
	assert.Equal(t, http.StatusOK, verify(a, "192.0.2.11", "admin"))
	assert.Equal(t, http.StatusForbidden, verify(a, "192.0.2.11", "open"), "policy removed")
}

func TestApp_RunReloadAndShutdown(t *testing.T) {
	t.Parallel()
	public, admin := freePort(t), freePort(t)
	path := setup(t, public, admin)
	var log bytes.Buffer
	a, err := New(context.Background(), options(path, &log))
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
	a, err := New(context.Background(), options(setup(t, ln.Addr().String(), "127.0.0.1:0"), io.Discard))
	require.NoError(t, err)
	err = a.Run(context.Background())
	require.ErrorContains(t, err, "listen")
}

func TestNew_Errors(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	require.NoError(t, os.Remove(filepath.Join(filepath.Dir(path), "admins.txt")))
	_, err := New(context.Background(), options(path, io.Discard))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = New(context.Background(), options(filepath.Join(t.TempDir(), "none.yaml"), io.Discard))
	require.Error(t, err)
}

func TestValidateAndCheck(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	r, err := Validate(options(path, io.Discard))
	require.NoError(t, err)
	assert.Len(t, r.Policy.Policies(), 2)
	assert.Equal(t, 1, r.Lists["admins"].Table.Size())
	assert.Len(t, r.GeoIP, 1)

	out, err := Check(context.Background(), options(path, io.Discard),
		&api.CheckRequest{IP: "192.0.2.11", Policy: "open"})
	require.NoError(t, err)
	assert.Equal(t, api.CheckResponse{
		Allowed: true, Reason: "rule", Policy: "open", Rule: "de",
		Geo: out.Geo,
	}, out)
	assert.Equal(t, "DE", out.Geo.Country)
	_, err = Check(context.Background(), options(path, io.Discard),
		&api.CheckRequest{IP: "x", Policy: "open"})
	require.Error(t, err)
	_, err = Check(context.Background(), options(path, io.Discard),
		&api.CheckRequest{IP: "192.0.2.11"})
	require.ErrorContains(t, err, "policy: required")

	// A bad request is reported before the lists are loaded, which may fetch for long.
	require.NoError(t, os.Remove(filepath.Join(filepath.Dir(path), "admins.txt")))
	_, err = Check(context.Background(), options(path, io.Discard),
		&api.CheckRequest{IP: "x", Policy: "open"})
	require.ErrorContains(t, err, "ip: not an IP address")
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
