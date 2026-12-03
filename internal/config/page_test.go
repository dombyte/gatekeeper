package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pagePolicies = "\npolicies:\n  a: [{allow: always}]\n  b: [{allow: always}]\n"

func TestLoad_DenyPage(t *testing.T) {
	t.Parallel()
	dir := write(t, map[string]string{
		"config.yaml": minimal + `
request: {id_header: X-Request-Id}
response:
  deny_page:
    template: pages/denied.html
    data: {title: "${TITLE}", contact: it@example.com}
    policies:
      a: {data: {title: A}}
      b: {template: pages/b.html}
` + pagePolicies,
		"pages/denied.html": "<p>{{.Data.title}}</p>",
		"pages/b.html":      "<p>b</p>",
	})
	cfg, err := Load(filepath.Join(dir, "config.yaml"), env(map[string]string{"TITLE": "Denied"}))
	require.NoError(t, err)
	assert.Equal(t, "X-Request-Id", cfg.Request.IDHeader)
	p := cfg.Response.DenyPage
	assert.Equal(t, filepath.Join(dir, "pages/denied.html"), p.Template)
	assert.Equal(t, "<p>{{.Data.title}}</p>", p.Text)
	assert.Equal(t, map[string]string{"title": "Denied", "contact": "it@example.com"}, p.Data)
	assert.Equal(t, map[string]string{"title": "A"}, p.Policies["a"].Data)
	assert.Empty(t, p.Policies["a"].Text, "takes the default template")
	assert.Equal(t, "<p>b</p>", p.Policies["b"].Text)
	assert.Equal(t, []string{
		filepath.Join(dir, "pages/denied.html"), filepath.Join(dir, "pages/b.html"),
	}, cfg.TemplateFiles())
}

func TestLoad_NoDenyPage(t *testing.T) {
	t.Parallel()
	cfg, err := load(t, map[string]string{"config.yaml": minimal + pagePolicies}, nil)
	require.NoError(t, err)
	assert.Empty(t, cfg.Response.DenyPage.Text)
	assert.Empty(t, cfg.TemplateFiles())
}

func TestLoad_DenyPageErrors(t *testing.T) {
	t.Parallel()
	page := map[string]string{"p.html": "x"}
	tests := map[string]struct {
		main  string
		files map[string]string
		want  string
	}{
		"missing file": {
			main: "response: {deny_page: {template: nope.html}}",
			want: "response.deny_page.template: stat ",
		},
		"too large": {
			main:  "response: {deny_page: {template: p.html}}",
			files: map[string]string{"p.html": strings.Repeat("x", maxPageSize+1)},
			want:  "response.deny_page.template: ",
		},
		"data without template": {
			main: "response: {deny_page: {data: {a: b}}}",
			want: "response.deny_page.data: needs response.deny_page.template",
		},
		"unknown policy": {
			main:  "response: {deny_page: {template: p.html, policies: {c: {data: {a: b}}}}}",
			files: page,
			want:  `response.deny_page.policies.c: unknown policy "c"`,
		},
		"override without any template": {
			main: "response: {deny_page: {policies: {a: {data: {a: b}}}}}",
			want: "response.deny_page.policies.a: needs a template",
		},
		"empty override": {
			main:  "response: {deny_page: {template: p.html, policies: {a: {}}}}",
			files: page,
			want:  "response.deny_page.policies.a: needs a template or data",
		},
		"missing override file": {
			main:  "response: {deny_page: {policies: {a: {template: nope.html}}}}",
			files: page,
			want:  "response.deny_page.policies.a.template: stat ",
		},
		"bad id header": {
			main: `request: {id_header: "X Id"}`,
			want: `request.id_header: "X Id" is no valid header name`,
		},
		"unknown page key": {
			main:  "response: {deny_page: {template: p.html, text: x}}",
			files: page,
			want:  "response.deny_page.text: unknown key",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{"config.yaml": minimal + tt.main + pagePolicies}
			for k, v := range tt.files {
				files[k] = v
			}
			_, err := load(t, files, nil)
			require.ErrorIs(t, err, ErrInvalid)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}
