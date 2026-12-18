package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/watch"
)

// page asks for the deny page of policy name as a browser.
func page(a *App, ip, name string) (int, string) {
	r := httptest.NewRequest(http.MethodGet, "/verify/"+name, http.NoBody)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", ip)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("X-Request-Id", "req-1")
	w := httptest.NewRecorder()
	a.public.Handler.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

const pageConfig = `request: {id_header: x-request-id}
response:
  deny_page:
    template: denied.html
    data: {title: Denied, contact: it}
    policies:
      open: {data: {title: Not here}}
`

// withPage adds pageConfig and its template to the configuration at path.
func withPage(t *testing.T, path, template string) {
	t.Helper()
	main, err := os.ReadFile(path)
	require.NoError(t, err)
	dir := filepath.Dir(path)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "denied.html"), []byte(template), 0o600))
	require.NoError(t, os.WriteFile(path, append(main, pageConfig...), 0o600))
}

func TestApp_DenyPage(t *testing.T) {
	t.Parallel()
	path := setup(t, "127.0.0.1:0", "127.0.0.1:0")
	withPage(t, path, "{{.Data.title}}/{{.Data.contact}} {{.ClientIP}} {{.Ref}}")
	a := newApp(t, path)
	ctx := context.Background()

	code, body := page(a, "192.0.2.11", "admin")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "Denied/it 192.0.2.11 req-1", body)
	_, body = page(a, "198.51.100.1", "open")
	assert.Equal(t, "Not here/it 198.51.100.1 req-1", body, "policy data over the default")
	code, body = page(a, "192.0.2.10", "admin")
	assert.Equal(t, http.StatusOK, code)
	assert.Empty(t, body)

	tmpl := filepath.Join(filepath.Dir(path), "denied.html")
	assert.Contains(t, watchPaths(a.cfg), watch.Path{Name: tmpl, Kind: watch.KindConfig})
	before := a.Current()
	require.NoError(t, os.WriteFile(tmpl, []byte("{{.Data.nope}}"), 0o600))
	err := a.reload(ctx, "config", watch.KindConfig)
	require.ErrorContains(t, err, "response.deny_page.template")
	assert.Same(t, before, a.Current(), "a broken template keeps the state")
	_, err = Validate(options(path, io.Discard))
	require.ErrorContains(t, err, `map has no entry for key "nope"`)

	require.NoError(t, os.WriteFile(tmpl, []byte("v2 {{.Data.title}}"), 0o600))
	require.NoError(t, a.reload(ctx, "config", watch.KindConfig))
	_, body = page(a, "192.0.2.11", "admin")
	assert.Equal(t, "v2 Denied", body)
	d, ok := a.DebugState().(*debugState)
	require.True(t, ok)
	assert.True(t, slices.Contains(d.Files, tmpl), "the template is listed on /debug/state")
}

func TestDenyPages_Example(t *testing.T) {
	t.Parallel()
	cfg, err := config.Load("../../example/config.yaml",
		func(k string) string { return map[string]string{"API_KEY": "k"}[k] })
	require.NoError(t, err)
	pages, err := denyPages(cfg)
	require.NoError(t, err)
	assert.NotNil(t, pages.Default)
	assert.Len(t, pages.Policies, 2)
}

func TestMergeData(t *testing.T) {
	t.Parallel()
	base := map[string]string{"a": "1", "b": "2"}
	assert.Equal(t, map[string]string{"a": "1", "b": "3", "c": "4"},
		mergeData(base, map[string]string{"b": "3", "c": "4"}))
	assert.Equal(t, map[string]string{"a": "1", "b": "2"}, base, "base is not modified")
}
