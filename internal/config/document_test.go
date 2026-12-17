package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_Documents(t *testing.T) {
	t.Parallel()
	ok := minimal + "policies: {a: [{allow: always}]}\n"
	for name, tt := range map[string]struct {
		content string
		want    error
	}{
		"trailing separator": {ok + "---\n", nil},
		"leading separator":  {"---\n" + ok, nil},
		"second document":    {ok + "---\nadmin: {token: x}\n", errDocuments},
		"self alias":         {minimal + "policies: {a: [{deny: &c {not: *c}}]}\n", errCycle},
		"alias cycle in x-":  {ok + "x-a: &a {b: [*a]}\n", errCycle},
		"reused anchor":      {minimal + "policies: {a: &r [{allow: always}], b: *r}\n", nil},
		"comments only":      {"# nothing\n", ErrEmpty},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, map[string]string{"config.yaml": tt.content}, nil)
			if tt.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.want.Error())
		})
	}
}

func TestAdminListen(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ content, want string }{
		"set":            {"admin: {listen: \"${A}:1\"}\nbogus: ${UNSET}\n", "h:1"},
		"unset":          {minimal, defaultAdminListen},
		"not YAML":       {"admin: [", defaultAdminListen},
		"wrong type too": {"admin: {listen: h:2, token: [a]}\n", "h:2"},
		"second doc":     {"admin: {listen: h:3}\n---\nbogus: 1\n", "h:3"},
		"alias cycle":    {"admin: {listen: h:4}\nx-a: &a [*a]\n", "h:4"},
		"syntax error":   {"a: 1\nadmin:\n  # c\n  listen: h:5\n\nb: [\nc: 2\n", "h:5"},
		"flow, error":    {"admin: {listen: h:6}\nb: [\n", "h:6"},
		"duplicate key":  {"admin: {listen: h:7}\nlists: {}\nlists: {}\n", "h:7"},
		"BOM and error":  {"\ufeffadmin: {listen: h:8}\nb: [\n", "h:8"},
	} {
		dir := write(t, map[string]string{"config.yaml": tt.content})
		got := AdminListen(dir+"/config.yaml", env(map[string]string{"A": "h"}))
		assert.Equal(t, tt.want, got, name)
	}
}

// A failed Load names the files the configuration refers to, so they can be watched.
func TestLoad_FailedNamesFiles(t *testing.T) {
	t.Parallel()
	cfg, err := load(t, map[string]string{"config.yaml": minimal + `
sources: [{path: missing}]
response: {deny_page: {template: page.html}}
`}, nil)
	require.ErrorIs(t, err, ErrInvalid)
	require.NotNil(t, cfg)
	assert.Equal(t, "missing", filepath.Base(cfg.SourceDirs[0]))
	assert.Equal(t, "page.html", filepath.Base(cfg.TemplateFiles()[0]))
}
