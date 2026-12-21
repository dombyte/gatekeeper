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
	assert.Len(t, cfg.Files, 4)
	assert.Len(t, cfg.SourceDirs, 1)
	require.Len(t, cfg.Clients, 1)
	assert.Equal(t, "shop-backend", cfg.Clients[0].Name)
	assert.Equal(t, StringList{"shop", "admin-login"}, cfg.Clients[0].Policies)
	assert.Equal(t, []string{"admins", "api-clients", "blocklist", "office"}, listNames(cfg))
	assert.Len(t, cfg.Policies, 11)
	bl := cfg.Lists[2]
	assert.True(t, filepath.IsAbs(bl.Sources[0].File))
	assert.Equal(t, ByteSize(16<<20), bl.Sources[1].MaxSize)
	assert.Equal(t, Duration(6*time.Hour), bl.Sources[1].Refresh)
	assert.Equal(t, "Bearer ", bl.Sources[1].Headers["Authorization"])
	assert.Contains(t, cfg.Response.DenyPage.Text, "{{.Ref}}")
	assert.Len(t, cfg.TemplateFiles(), 1)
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
policies:
  all: [{allow: always}]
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
	assert.True(t, cfg.Policies[0].Rules[0].Allow.Always)
}

func TestLoad_SourcesMergeAndNormalise(t *testing.T) {
	t.Parallel()
	_, err := load(t, map[string]string{
		"config.yaml": minimal + "sources: [{path: policies/}]\n",
		"policies/a.yaml": `
lists:
  admins: [{file: ../lists/admins.txt}]
policies:
  admin:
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
policies:
  admin: [{allow: {list: admins}}, {use: base}]
`,
		"policies/b.yml": "policies:\n  base: [{deny: {country: [RU]}}]\n",
	}, nil)
	require.NoError(t, err)
	assert.Len(t, cfg.Files, 3)
	assert.Equal(t, filepath.Join(filepath.Dir(cfg.Files[0]), "lists", "admins.txt"),
		cfg.Lists[0].Sources[0].File)
	assert.Equal(t, []string{"admin", "base"},
		[]string{cfg.Policies[0].Name, cfg.Policies[1].Name}, "sorted by name")
}

func TestLoad_Errors(t *testing.T) {
	t.Parallel()
	route := "\npolicies:\n  r: [{allow: always}]\n"
	tests := map[string]struct {
		files map[string]string
		want  []string
	}{
		"unknown key with path": {
			files: map[string]string{"config.yaml": minimal + `
policies:
  r:
    - allow: {lisst: x}
`},
			want: []string{"policies.r[0].allow.lisst: unknown key (line 6)"},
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
			want: []string{`more.yaml: policies.r: policy "r" is already defined in`},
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
		"host header":       {`[{deny: {header: {host: present}}}]`, "auth request's host"},
		"upgrade header":    {`[{deny: {header: {Upgrade: present}}}]`, "removed before the auth request"},
		"connection header": {`[{deny: {header: {Proxy_Connection: present}}}]`, "hop-by-hop header"},
		"lowercase country": {`[{allow: {country: [de]}}]`, "no ISO 3166-1"},
		"bad region":        {`[{allow: {region: [DE]}}]`, "no ISO 3166-2"},
		"asn needs db":      {`[{allow: {asn: 3320}}]`, "needs geoip.asn"},
		"asn zero":          {`[{allow: {asn: [0]}}]`, "0 is no AS number"},
		"bad asn":           {`[{allow: {asn: [ASx]}}]`, "no AS number"},
		"city needs db":     {`[{allow: {city: [Munich]}}]`, "need geoip.city"},
		"empty header map":  {`[{allow: {header: {}}}]`, "header: must not be empty"},
		"empty header and":  {`[{allow: {cidr: 10.0.0.0/8, header: {}}}]`, "must not be empty"},
		"bad regex":         {`[{allow: {header: {X-A: {regex: "("}}}}]`, "no valid regular expression"},
		// Matchers on the request URL are gone: the proxy selects the policy by name.
		"removed method": {`[{allow: {method: [GET]}}]`, "allow.method: unknown key"},
		"removed path":   {`[{allow: {path: [/a]}}]`, "allow.path: unknown key"},
		"removed exact":  {`[{allow: {path_exact: [/a]}}]`, "allow.path_exact: unknown key"},
		"removed regex":  {`[{allow: {path_regex: [a]}}]`, "allow.path_regex: unknown key"},
		"empty equals":   {`[{allow: {header: {X-A: {equals: [""]}}}}]`, "equals: \"\": empty"},
		"two header matches": {
			`[{allow: {header: {X-A: {equals: a, prefix: b}}}}]`, "exactly one of present",
		},
		"bad header name":  {`[{allow: {header: {"X A": present}}}]`, "no valid header name"},
		"bad header match": {`[{allow: {header: {X-A: there}}}]`, "expected present, absent"},
		"bad rule name":    {`[{name: Admins, allow: always}]`, "must be lowercase"},
		"empty suffix":     {`[{allow: {header: {X-A: {suffix: [""]}}}}]`, "suffix: \"\": empty"},
		"empty contains":   {`[{allow: {header: {X-A: {contains: []}}}}]`, "contains: must not be empty"},
		"suffix and contains": {
			`[{allow: {header: {X-A: {suffix: a, contains: b}}}}]`, "suffix, contains and regex",
		},
		"bad continent":       {`[{allow: {continent: [EUR]}}]`, "no continent code (AF, AN"},
		"continent needs db":  {`[{allow: {continent: EU}}]`, "continent: needs geoip.country"},
		"asn_org needs db":    {`[{allow: {asn_org: Example}}]`, "asn_org: needs geoip.asn"},
		"empty asn_org":       {`[{allow: {asn_org: []}}]`, "asn_org: must not be empty"},
		"empty time":          {`[{allow: {time: {}}}]`, "time: needs weekdays or hours"},
		"time zone only":      {`[{allow: {time: {zone: UTC}}}]`, "needs weekdays or hours"},
		"bad zone":            {`[{allow: {time: {zone: Mars/Base, hours: 08:00-18:00}}}]`, "no IANA time zone"},
		"local zone":          {`[{allow: {time: {zone: Local, hours: 08:00-18:00}}}]`, "depends on the host"},
		"bad weekday":         {`[{allow: {time: {weekdays: [monday]}}}]`, `"monday": no weekday`},
		"bad weekday range":   {`[{allow: {time: {weekdays: [mon-xyz]}}}]`, "no weekday"},
		"empty weekdays":      {`[{allow: {time: {weekdays: []}}}]`, "weekdays: must not be empty"},
		"empty hours":         {`[{allow: {time: {hours: []}}}]`, "hours: must not be empty"},
		"bad hours":           {`[{allow: {time: {hours: ["8-18"]}}}]`, "no time range"},
		"hours past midnight": {`[{allow: {time: {hours: ["08:00-24:01"]}}}]`, "no time range"},
		"start at 24:00":      {`[{allow: {time: {hours: ["24:00-06:00"]}}}]`, "no time range"},
		"signed hours":        {`[{allow: {time: {hours: ["+8:00-18:00"]}}}]`, "no time range"},
		"equal hours":         {`[{allow: {time: {hours: ["08:00-08:00"]}}}]`, "start and end are equal"},
		"unknown time key":    {`[{allow: {time: {days: [mon]}}}]`, "time.days: unknown key"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := load(t, map[string]string{"config.yaml": minimal +
				"lists: {admins: [{file: a.txt}]}\npolicies:\n  r: " +
				tt.rules + "\n"}, nil)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestParseWeekdays(t *testing.T) {
	t.Parallel()
	bits := func(days ...time.Weekday) uint8 {
		var b uint8
		for _, d := range days {
			b |= 1 << d
		}
		return b
	}
	tests := map[string]uint8{
		"mon":     bits(time.Monday),
		"sun":     bits(time.Sunday),
		"mon-fri": bits(time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday),
		"fri-mon": bits(time.Friday, time.Saturday, time.Sunday, time.Monday),
		"sat-sat": bits(time.Saturday),
	}
	for in, want := range tests {
		got, err := ParseWeekdays(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "Mon", "monday", "mo", "mon-", "-fri", "onm", "mon-fri-sat"} {
		_, err := ParseWeekdays(bad)
		assert.Error(t, err, bad)
	}
}

func TestParseHours(t *testing.T) {
	t.Parallel()
	tests := map[string][2]int{
		"08:00-18:00": {480, 1080},
		"00:00-24:00": {0, 1440},
		"22:30-06:15": {1350, 375},
		"23:59-00:00": {1439, 0},
	}
	for in, want := range tests {
		start, end, err := ParseHours(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, [2]int{start, end}, in)
	}
	for _, bad := range []string{
		"", "08:00", "8:00-18:00", "08:60-18:00", "25:00-26:00", "24:00-01:00", "08:00-08:00",
		"08:00-18:00-19:00", "0a:00-18:00", " 8:00-18:00",
	} {
		_, _, err := ParseHours(bad)
		assert.Error(t, err, bad)
	}
}

func TestLoadZone(t *testing.T) {
	t.Parallel()
	loc, err := LoadZone("")
	require.NoError(t, err)
	assert.Equal(t, time.UTC, loc)
	loc, err = LoadZone("Europe/Berlin")
	require.NoError(t, err)
	assert.Equal(t, "Europe/Berlin", loc.String())
	_, err = LoadZone("Local")
	assert.Error(t, err)
}

func TestLoad_NullValueRejected(t *testing.T) {
	t.Parallel()
	// A key written with no value leaves a matcher or a field unset, which would
	// silently widen a rule. Each of these must be an error naming the field.
	tests := map[string]string{
		"null list matcher":   "lists: {a: [{file: a.txt}]}\npolicies:\n  r: [{allow: {cidr: [10.0.0.0/8], list:}}]\n",
		"null action":         "policies:\n  r: [{allow:}]\n",
		"null rule name":      "policies:\n  r: [{name:, allow: always}]\n",
		"null not combinator": "policies:\n  r: [{allow: {cidr: [10.0.0.0/8], not:}}]\n",
		"tilde country":       "policies:\n  r: [{allow: {cidr: [10.0.0.0/8], country: ~}}]\n",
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
		`policies: {r: [{allow: {cidr: [""]}}]}` + "\n"}, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "has no value")
}

func TestLoad_ExpandedNullStaysString(t *testing.T) {
	t.Parallel()
	// ${VAR} holding a YAML null token must become the string, not disable the field:
	// an admin token of "null" is a 4-character token, not an empty one.
	cfg, err := load(t, map[string]string{"config.yaml": minimal +
		"admin:\n  listen: \"127.0.0.1:9090\"\n  token: ${TOK}\n" +
		"policies: {r: [{allow: always}]}\n"},
		map[string]string{"TOK": "null"})
	require.NoError(t, err)
	assert.Equal(t, "null", cfg.Admin.Token)

	// A plain matcher value from a null-token variable is a validation error, not dropped.
	_, err = load(t, map[string]string{"config.yaml": minimal +
		"policies:\n  r:\n    - allow:\n        header: {X-A: present}\n        cidr: ${NET}\n"},
		map[string]string{"NET": "~"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "cidr")
}

// os.Expand drops a "${" without "}" silently: "${TOKEN" would be the token "TOKEN".
func TestLoad_UnfinishedReference(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"${TOKEN", "${}", "a-${", "$$${TOKEN", "${:-x}",
		// A default is taken as it is written: nothing in it is expanded or unescaped.
		"${TOKEN:-${OTHER}}", "${U:-x$$y}", "${U:-$TOKEN}",
	} {
		_, err := load(t, map[string]string{"config.yaml": minimal +
			"admin: {token: \"" + value + "\"}\npolicies: {r: [{allow: always}]}\n"},
			map[string]string{"TOKEN": "s"})
		require.ErrorContains(t, err, "admin.token: malformed ${", value)
	}
	cfg, err := load(t, map[string]string{"config.yaml": minimal +
		"admin: {token: \"$${x\"}\npolicies: {r: [{allow: always}]}\n"}, nil)
	require.NoError(t, err)
	assert.Equal(t, "${x", cfg.Admin.Token)
}

func TestLoad_RouteAndListErrors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		body string
		want string
	}{
		"no rules":      {`policies: {a: []}`, "policies.a: needs at least one rule"},
		"policy name":   {`policies: {"": [{allow: always}]}`, "must be lowercase"},
		"upper name":    {`policies: {Admin: [{allow: always}]}`, "must be lowercase"},
		"slash in name": {`policies: {"a/b": [{allow: always}]}`, "must be lowercase"},
		// Routes are gone: the proxy names a policy, so an old configuration fails.
		"removed routes": {`routes: [{name: a, rules: [{allow: always}]}]`, "routes: unknown key"},
		// Keys of the removed host and path selection fail loudly instead of being ignored.
		"removed uri header": {
			"request: {uri_header: X-Forwarded-Uri}", "request.uri_header: unknown key",
		},
		"removed lowercase": {"request: {lowercase_paths: true}", "lowercase_paths: unknown key"},
		"no sources":        {`lists: {a: []}`, "needs at least one source"},
		"both":              {`lists: {a: [{file: x, url: "https://x"}]}`, "exactly one of file and url"},
		"http url":          {`lists: {a: [{url: "http://x/l"}]}`, "must be an https:// URL"},
		"low refresh":       {`lists: {a: [{url: "https://x/l", refresh: 10s}]}`, "at least 1m0s"},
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
x-rules: &rules [{allow: {cidr: 10.0.0.0/8}}]
policies:
  a: *rules
`}, nil)
	require.NoError(t, err)
	assert.Equal(t, StringList{"10.0.0.0/8"}, cfg.Policies[0].Rules[0].Allow.CIDR)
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
