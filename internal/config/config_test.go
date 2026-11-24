package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// env returns a getenv function backed by vars.
func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// write creates the files (name → content) below a temp dir and returns the dir.
func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return dir
}

const minimal = `version: 1
trusted_proxies: [10.0.0.1, "fd00::/8", "192.168.1.0/24"]
`

func load(t *testing.T, files map[string]string, vars map[string]string) (*Config, error) {
	t.Helper()
	dir := write(t, files)
	return Load(filepath.Join(dir, "config.yaml"), env(vars))
}

func TestLoad_ExampleConfig(t *testing.T) {
	t.Parallel()
	cfg, err := Load("../../example/config.yaml", env(map[string]string{"API_KEY": "k"}))
	require.NoError(t, err)
	assert.Len(t, cfg.Files, 3)
	assert.Len(t, cfg.SourceDirs, 1)
	assert.Equal(t, []string{"admins", "api-clients", "blocklist", "office"}, listNames(cfg))
	assert.Len(t, cfg.Routes, 5)
	bl := cfg.Lists[2]
	assert.True(t, filepath.IsAbs(bl.Sources[0].File))
	assert.Equal(t, ByteSize(16<<20), bl.Sources[1].MaxSize)
	assert.Equal(t, Duration(6*time.Hour), bl.Sources[1].Refresh)
	assert.Equal(t, "Bearer ", bl.Sources[1].Headers["Authorization"])
}

func listNames(cfg *Config) []string {
	var out []string
	for _, l := range cfg.Lists {
		out = append(out, l.Name)
	}
	return out
}

func TestLoad_Defaults(t *testing.T) {
	t.Parallel()
	cfg, err := load(t, map[string]string{"config.yaml": minimal + `
routes:
  - name: all
    rules: [{allow: always}]
`}, nil)
	require.NoError(t, err)
	assert.Equal(t, ":8080", cfg.Server.Listen)
	assert.Equal(t, "127.0.0.1:9090", cfg.Admin.Listen)
	assert.Equal(t, Duration(5*time.Second), cfg.Server.ReadTimeout)
	assert.Equal(t, "full", cfg.Log.IP)
	assert.Equal(t, "deny", cfg.Log.Decisions)
	assert.Equal(t, 403, cfg.Response.DenyStatus)
	assert.Equal(t, "X-Forwarded-For", cfg.Request.ClientIPHeader)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("fd00::/8"),
		netip.MustParsePrefix("192.168.1.0/24"),
	}, cfg.TrustedProxies)
	r := cfg.Routes[0]
	assert.Equal(t, StringList{"*"}, r.Host)
	assert.Equal(t, StringList{"/"}, r.Path)
	assert.True(t, r.Rules[0].Allow.Always)
}

func TestLoad_SourcesMergeAndNormalise(t *testing.T) {
	t.Parallel()
	_, err := load(t, map[string]string{
		"config.yaml": minimal + "sources: [{path: policies/}]\n",
		"policies/a.yaml": `
lists:
  admins: [{file: ../lists/admins.txt}]
routes:
  - name: admin
    host: [Admin.Example.COM., "*.Example.com"]
    path: [/admin/, /]
    rules:
      - name: admins
        allow: {list: admins, header: {X-Key: {equals: secret}}}
`,
		"policies/b.yml": `
policies:
  base: [{deny: {country: [RU]}}]
`,
		"policies/.hidden.yaml": "not: [valid",
		"policies/readme.txt":   "ignored",
		"config2/x.yaml":        "",
	}, nil)
	// country needs a GeoIP database
	require.ErrorContains(t, err, "needs geoip.country or geoip.city")

	cfg, err := load(t, map[string]string{
		"config.yaml": minimal + "geoip: {country: /x.mmdb}\nsources: [{path: policies/}]\n",
		"policies/a.yaml": `
lists:
  admins: [{file: ../lists/admins.txt}]
routes:
  - name: admin
    host: [Admin.Example.COM., "*.Example.com"]
    path: [/admin/, /]
    rules: [{allow: {list: admins}}, {use: base}]
`,
		"policies/b.yml": "policies:\n  base: [{deny: {country: [RU]}}]\n",
	}, nil)
	require.NoError(t, err)
	assert.Len(t, cfg.Files, 3)
	r := cfg.Routes[0]
	assert.Equal(t, StringList{"admin.example.com", "*.example.com"}, r.Host)
	assert.Equal(t, StringList{"/admin", "/"}, r.Path)
	assert.Equal(t, filepath.Join(filepath.Dir(cfg.Files[0]), "lists", "admins.txt"),
		cfg.Lists[0].Sources[0].File)
	assert.Equal(t, "base", cfg.Policies[0].Name)
}

func TestLoad_Errors(t *testing.T) {
	t.Parallel()
	route := "\nroutes:\n  - name: r\n    rules: [{allow: always}]\n"
	tests := map[string]struct {
		files map[string]string
		want  []string
	}{
		"unknown key with path": {
			files: map[string]string{"config.yaml": minimal + `
routes:
  - name: r
    rules:
      - allow: {lisst: x}
`},
			want: []string{"routes[0].rules[0].allow.lisst: unknown key (line 7)"},
		},
		"unknown top-level key": {
			files: map[string]string{"config.yaml": minimal + "precedence: deny\n" + route},
			want:  []string{"precedence: unknown key"},
		},
		"missing variable": {
			files: map[string]string{"config.yaml": minimal + "admin: {token: \"${TOKEN}\"}" + route},
			want:  []string{"admin.token: $TOKEN is not set"},
		},
		"no trusted proxies": {
			files: map[string]string{"config.yaml": "version: 1" + route},
			want:  []string{"trusted_proxies: at least one proxy"},
		},
		"bad proxy": {
			files: map[string]string{"config.yaml": "version: 1\ntrusted_proxies: [x]" + route},
			want:  []string{`trusted_proxies[0]: "x" is no IP address`},
		},
		"proxy with host bits": {
			files: map[string]string{"config.yaml": "version: 1\ntrusted_proxies: [10.1.2.3/8]" + route},
			want:  []string{"trusted_proxies[0]: host bits set: 10.1.2.3/8 is not 10.0.0.0/8"},
		},
		"duration without unit": {
			files: map[string]string{"config.yaml": minimal + "server: {read_timeout: 30}" + route},
			want:  []string{"no duration with a unit"},
		},
		"statuses": {
			files: map[string]string{"config.yaml": minimal +
				"response: {allow_status: 403, deny_status: 200}" + route},
			want: []string{"allow_status: must be 2xx", "deny_status: must be 4xx"},
		},
		"wrong version": {
			files: map[string]string{"config.yaml": "version: 2\ntrusted_proxies: [::1]" + route},
			want:  []string{"version: must be 1"},
		},
		"duplicate across files": {
			files: map[string]string{
				"config.yaml": minimal + "sources: [{path: more.yaml}]" + route,
				"more.yaml":   route,
			},
			want: []string{`more.yaml: routes[0]: route "r" is already defined in`},
		},
		"missing source": {
			files: map[string]string{"config.yaml": minimal + "sources: [{path: nope/}]" + route},
			want:  []string{"sources[0].path:"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, tt.files, nil)
			require.ErrorIs(t, err, ErrInvalid)
			for _, w := range tt.want {
				assert.ErrorContains(t, err, w)
			}
		})
	}
}

func TestLoad_RuleErrors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		rules string
		want  string
	}{
		"two actions":       {`[{allow: always, deny: always}]`, "exactly one of allow, deny and use"},
		"no action":         {`[{name: x}]`, "exactly one of allow, deny and use"},
		"unknown list":      {`[{allow: {list: nope}}]`, `"nope": unknown list`},
		"unknown policy":    {`[{use: nope}]`, `unknown policy "nope"`},
		"empty condition":   {`[{allow: {}}]`, "needs at least one matcher"},
		"bad scalar":        {`[{allow: never}]`, "expected always or a map"},
		"empty any":         {`[{allow: {any: []}}]`, "any: must not be empty"},
		"bad cidr":          {`[{allow: {cidr: [10.0.0.0/33]}}]`, "no IP address or CIDR"},
		"cidr host bits":    {`[{allow: {cidr: [10.1.2.3/8]}}]`, "host bits must be zero"},
		"trimmed segment":   {`[{allow: {path: [/admin.]}}]`, "no segment ending in ."},
		"host header":       {`[{deny: {header: {host: present}}}]`, "matched by the route's host"},
		"upgrade header":    {`[{deny: {header: {Upgrade: present}}}]`, "removed before the auth request"},
		"connection header": {`[{deny: {header: {Proxy_Connection: present}}}]`, "hop-by-hop header"},
		"lowercase country": {`[{allow: {country: [de]}}]`, "no ISO 3166-1"},
		"bad region":        {`[{allow: {region: [DE]}}]`, "no ISO 3166-2"},
		"asn needs db":      {`[{allow: {asn: 3320}}]`, "needs geoip.asn"},
		"asn zero":          {`[{allow: {asn: [0]}}]`, "0 is no AS number"},
		"bad asn":           {`[{allow: {asn: [ASx]}}]`, "no AS number"},
		"city needs db":     {`[{allow: {city: [Munich]}}]`, "need geoip.city"},
		"lowercase method":  {`[{allow: {method: [get]}}]`, "no HTTP method"},
		"relative path":     {`[{allow: {path: [admin]}}]`, "no path"},
		"exact trailing /":  {`[{allow: {path_exact: /a/}}]`, "not a normalised path"},
		"dot segment":       {`[{allow: {path: /a/../b}}]`, "not a normalised path"},
		"path parameter":    {`[{allow: {path: "/a;b"}}]`, "contain no ?"},
		"empty header map":  {`[{allow: {header: {}}}]`, "header: must not be empty"},
		"empty header and":  {`[{allow: {cidr: 10.0.0.0/8, header: {}}}]`, "must not be empty"},
		"bad regex":         {`[{allow: {path_regex: ["("]}}]`, "no valid regular expression"},
		"empty equals":      {`[{allow: {header: {X-A: {equals: [""]}}}}]`, "equals: \"\": empty"},
		"two header matches": {
			`[{allow: {header: {X-A: {equals: a, prefix: b}}}}]`, "exactly one of present",
		},
		"bad header name":  {`[{allow: {header: {"X A": present}}}]`, "no valid header name"},
		"bad header match": {`[{allow: {header: {X-A: there}}}]`, "expected present, absent"},
		"bad rule name":    {`[{name: Admins, allow: always}]`, "must be lowercase"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, map[string]string{"config.yaml": minimal +
				"lists: {admins: [{file: a.txt}]}\nroutes:\n  - name: r\n    rules: " +
				tt.rules + "\n"}, nil)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestLoad_NullValueRejected(t *testing.T) {
	t.Parallel()
	// A key written with no value leaves a matcher or a route field unset, which would
	// silently widen a rule. Each of these must be an error naming the field.
	tests := map[string]string{
		"null list matcher":   "lists: {a: [{file: a.txt}]}\nroutes:\n  - name: r\n    rules: [{allow: {path: [/admin], list:}}]\n",
		"null action":         "routes:\n  - name: r\n    rules: [{allow:}]\n",
		"null host":           "routes:\n  - name: r\n    host:\n    rules: [{allow: always}]\n",
		"null not combinator": "routes:\n  - name: r\n    rules: [{allow: {method: [GET], not:}}]\n",
		"tilde country":       "routes:\n  - name: r\n    rules: [{allow: {path: [/a], country: ~}}]\n",
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, map[string]string{"config.yaml": minimal + body}, nil)
			require.Error(t, err)
			assert.ErrorContains(t, err, "has no value")
		})
	}
	// A quoted empty string stays a value (it is not null): it reaches validation, which
	// rejects an empty matcher value with its own message, not "has no value".
	_, err := load(t, map[string]string{"config.yaml": minimal +
		`routes: [{name: r, rules: [{allow: {cidr: [""]}}]}]` + "\n"}, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "has no value")
}

func TestLoad_ExpandedNullStaysString(t *testing.T) {
	t.Parallel()
	// ${VAR} holding a YAML null token must become the string, not disable the field:
	// an admin token of "null" is a 4-character token, not an empty one.
	cfg, err := load(t, map[string]string{"config.yaml": minimal +
		"admin:\n  listen: \"127.0.0.1:9090\"\n  token: ${TOK}\n" +
		"routes: [{name: r, rules: [{allow: always}]}]\n"},
		map[string]string{"TOK": "null"})
	require.NoError(t, err)
	assert.Equal(t, "null", cfg.Admin.Token)

	// A plain matcher value from a null-token variable is a validation error, not dropped.
	_, err = load(t, map[string]string{"config.yaml": minimal +
		"routes:\n  - name: r\n    rules:\n      - allow:\n          path: [/a]\n          cidr: ${NET}\n"},
		map[string]string{"NET": "~"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "cidr")
}

func TestLoad_RouteAndListErrors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		body string
		want string
	}{
		"duplicate host and path": {
			`routes:
  - {name: a, host: x.de, path: /a/, rules: [{allow: always}]}
  - {name: b, host: X.de, path: /a, rules: [{allow: always}]}`,
			`host "x.de" and path "/a" are also used by route "a"`,
		},
		"bad host": {`routes: [{name: a, host: "a*.de", rules: [{allow: always}]}]`, "no host name"},
		"no rules": {`routes: [{name: a}]`, "needs at least one rule"},
		"bad path": {`routes: [{name: a, path: "/a?b", rules: [{allow: always}]}]`, "must start with /"},
		"dot path": {`routes: [{name: a, path: /a/./b, rules: [{allow: always}]}]`, "normalised"},
		"upper path": {
			"request: {lowercase_paths: true}\nroutes: [{name: a, path: /Admin, rules: " +
				"[{deny: {path: /X}}]}]",
			"must be lowercase",
		},
		"route name":  {`routes: [{name: "", rules: [{allow: always}]}]`, "must be lowercase"},
		"no sources":  {`lists: {a: []}`, "needs at least one source"},
		"both":        {`lists: {a: [{file: x, url: "https://x"}]}`, "exactly one of file and url"},
		"http url":    {`lists: {a: [{url: "http://x/l"}]}`, "must be an https:// URL"},
		"low refresh": {`lists: {a: [{url: "https://x/l", refresh: 10s}]}`, "at least 1m0s"},
		"file refresh": {
			`lists: {a: [{file: x, refresh: 1h}]}`,
			"refresh, timeout and headers are for url sources only",
		},
		"bad size": {`lists: {a: [{file: x, max_size: 10}]}`, "no size with a unit"},
		"cycle": {`policies:
  a: [{use: b}]
  b: [{use: a}]`, "use cycle: a → b → a"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, map[string]string{"config.yaml": minimal + tt.body + "\n"}, nil)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestLoad_FileErrors(t *testing.T) {
	t.Parallel()
	_, err := Load(filepath.Join(t.TempDir(), "none.yaml"), env(nil))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = load(t, map[string]string{"config.yaml": ""}, nil)
	require.ErrorIs(t, err, ErrEmpty)
	_, err = load(t, map[string]string{"config.yaml": "a: [b"}, nil)
	require.Error(t, err)
}

func TestLoad_AnchorsAndExtensions(t *testing.T) {
	t.Parallel()
	cfg, err := load(t, map[string]string{"config.yaml": minimal + `
x-rules: &rules [{allow: {method: GET}}]
routes:
  - name: a
    rules: *rules
`}, nil)
	require.NoError(t, err)
	assert.Equal(t, StringList{"GET"}, cfg.Routes[0].Rules[0].Allow.Method)
}

func TestParseByteSize(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int64{
		"16MiB": 16 << 20, "500KB": 500_000, "1GiB": 1 << 30, "10B": 10, "2 MB": 2_000_000,
	} {
		got, err := parseByteSize(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"10", "MiB", "-1KB", "99999999999999999GiB"} {
		_, err := parseByteSize(in)
		assert.Error(t, err, in)
	}
}

func TestRestartFields(t *testing.T) {
	t.Parallel()
	a := &Config{Version: 1, Server: Server{Listen: ":1"}, Log: Log{Level: "info", IP: "full"}}
	b := *a
	assert.Empty(t, RestartFields(a, &b))
	b.Log.IP = "none" // applied at runtime
	b.Lists = []List{{Name: "x"}}
	assert.Empty(t, RestartFields(a, &b))
	b.Server.Listen = ":2"
	b.Log.Level = "debug"
	assert.Equal(t, []string{"server", "log.level"}, RestartFields(a, &b))
}

func TestFieldError(t *testing.T) {
	t.Parallel()
	err := error(&FieldError{File: "f.yaml", Path: "a.b", Problem: "bad"})
	assert.Equal(t, "f.yaml: a.b: bad", err.Error())
	assert.True(t, errors.Is(err, ErrInvalid))
	assert.Equal(t, "bad", (&FieldError{Problem: "bad"}).Error())
	assert.True(t, strings.HasPrefix((&FieldError{File: "f", Problem: "p"}).Error(), "f: "))
}
