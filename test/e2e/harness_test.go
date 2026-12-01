//go:build e2e

// Package e2e tests the gatekeeper binary from the outside: it builds it (with the race
// detector unless GATEKEEPER_E2E_RACE=0), writes configurations, lists and GeoIP files
// to temp dirs, starts real processes and talks HTTP to their listeners. Run with
// `make e2e`.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/geoip/geoiptest"
)

// binary is the gatekeeper built by TestMain.
var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "gatekeeper-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = filepath.Join(dir, "gatekeeper")
	args := []string{"build", "-o", binary}
	if os.Getenv("GATEKEEPER_E2E_RACE") != "0" {
		args = append(args, "-race")
	}
	build := exec.Command("go", append(args, "../../cmd/gatekeeper")...)
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

const (
	adminToken = "e2e-admin-token-not-a-secret"
	apiKey     = "e2e-api-key-not-a-secret"
	waitFor    = 10 * time.Second
	tick       = 50 * time.Millisecond
)

// env is a test setup: its files, the remote list server and the environment of the
// processes.
type env struct {
	t      *testing.T
	dir    string
	public string
	admin  string
	remote *remoteList
	vars   []string
}

// remoteList is an HTTPS server with a list whose content a test can change.
type remoteList struct {
	srv  *httptest.Server
	mu   sync.Mutex
	body string
	hits int
}

func (r *remoteList) set(body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.body = body
}

func (r *remoteList) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

// The address plan of the GeoIP test databases.
var geoNets = []geoiptest.Network{
	{
		CIDR: "100.64.0.0/11", Continent: "EU", Country: "DE", Region: "BY", City: "Munich",
		ASN: 3320,
	},
	{
		CIDR: "100.96.0.0/11", Continent: "EU", Country: "DE", Region: "HE", City: "Frankfurt",
		ASN: 64501, ASNOrg: "Example Hosting GmbH",
	},
	{
		CIDR: "100.112.0.0/12", Continent: "EU", Country: "AT", Region: "9", City: "Vienna",
		ASN: 64500,
	},
	{CIDR: "198.18.0.0/15", Continent: "NA", Country: "US", ASN: 64502},
	{CIDR: "198.51.100.0/24", Country: "DE", ASN: 3320},
	{CIDR: "203.0.113.0/24", Country: "DE", ASN: 3320},
}

// newEnv writes the standard setup: a main file with every listener, log and GeoIP
// setting, a source directory with lists and policies, local list files and an
// HTTPS list (served by a test server whose certificate the process trusts through
// SSL_CERT_FILE).
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), public: freeAddr(t), admin: freeAddr(t)}
	e.remote = &remoteList{body: "# remote\n198.51.100.66\n"}
	e.remote.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		e.remote.mu.Lock()
		defer e.remote.mu.Unlock()
		e.remote.hits++
		_, _ = io.WriteString(w, e.remote.body)
	}))
	t.Cleanup(e.remote.srv.Close)
	certFile := filepath.Join(e.dir, "ca.pem")
	e.write("ca.pem", string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: e.remote.srv.Certificate().Raw,
	})))
	e.vars = []string{
		"SSL_CERT_FILE=" + certFile, "E2E_ADMIN_TOKEN=" + adminToken,
		"E2E_API_KEY=" + apiKey, "HOME=" + e.dir,
	}
	e.copyGeo("GeoLite2-Country", geoNets)
	e.copyGeo("GeoLite2-City", geoNets)
	e.copyGeo("GeoLite2-ASN", geoNets)
	e.write("config.yaml", e.mainConfig("60s"))
	e.write("lists/admins.txt", "192.0.2.10\n2001:db8:a::/48\n")
	e.write("lists/block.txt", "# local blocklist\n203.0.113.5\n")
	e.write("policies/policies.yaml", e.policies(""))
	return e
}

func (e *env) mainConfig(idle string) string {
	return fmt.Sprintf(`version: 1
server: {listen: %q, read_timeout: 5s, write_timeout: 5s, idle_timeout: %s}
admin: {listen: %q, token: "${E2E_ADMIN_TOKEN}"}
log: {level: info, format: json, ip: truncate, decisions: all}
cache_dir: cache
trusted_proxies: [127.0.0.1/32, ::1/128]
geoip:
  country: geo/GeoLite2-Country.mmdb
  city: geo/GeoLite2-City.mmdb
  asn: geo/GeoLite2-ASN.mmdb
sources: [{path: policies}]
`, e.public, idle, e.admin)
}

// policies is the source file; extra is inserted as the first rule of policy shop.
func (e *env) policies(extra string) string {
	return fmt.Sprintf(`lists:
  admins: [{file: ../lists/admins.txt}]
  blocklist:
    - file: ../lists/block.txt
    - url: %s/drop.txt?token=query-secret
      refresh: 1m
      timeout: 5s
policies:
  baseline:
    - {name: blocklist, deny: {list: blocklist}}
    - {name: dach, deny: {not: {country: [DE, AT, CH]}}}
  admin: [{name: admins, allow: {list: admins}}]
  shop:
%s    - use: baseline
    - {name: everyone, allow: always}
  api:
    - {name: key, allow: {header: {X-Api-Key: {equals: ["${E2E_API_KEY}"]}}}}
    - {name: client, allow: {header: {X-Client: {regex: '^app/[0-9]+$'}}}}
  geo:
    - {name: bad-asn, deny: {asn: [64500]}}
    - {name: munich, allow: {region: [DE-BY], city: [munich]}}
  public: [{name: open, allow: always}]
  places:
    - {name: hoster, deny: {asn_org: [example hosting gmbh]}}
    - {name: europe, allow: {continent: [EU]}}
  agents:
    - {name: scripts, deny: {header: {User-Agent: {contains: [curl/]}}}}
    - {name: corp, allow: {header: {X-Ssl-Client-S-Dn: {suffix: [",O=Example"]}}}}
  hours:
    - name: office
      allow: {time: {zone: Europe/Berlin, weekdays: [mon-fri], hours: [08:00-18:00]}}
`, e.remote.srv.URL, extra)
}

func (e *env) path(name string) string { return filepath.Join(e.dir, name) }

// write replaces a file atomically (temp file + rename), as editors and ConfigMaps do.
func (e *env) write(name, content string) {
	e.t.Helper()
	p := e.path(name)
	require.NoError(e.t, os.MkdirAll(filepath.Dir(p), 0o750))
	tmp := p + ".tmp"
	require.NoError(e.t, os.WriteFile(tmp, []byte(content), 0o600))
	require.NoError(e.t, os.Rename(tmp, p))
}

// copyGeo writes a GeoIP database of the given type to geo/<type>.mmdb.
func (e *env) copyGeo(dbType string, nets []geoiptest.Network) {
	e.t.Helper()
	raw, err := os.ReadFile(geoiptest.Write(e.t, dbType, nets))
	require.NoError(e.t, err)
	e.write("geo/"+dbType+".mmdb", string(raw))
}

// proc is a running gatekeeper process.
type proc struct {
	e    *env
	cmd  *exec.Cmd
	out  *syncBuffer
	done chan error
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// run executes a gatekeeper command to its end and returns the exit code and output.
func (e *env) run(args ...string) (int, string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, append(args, "-c", e.path("config.yaml"))...)
	cmd.Env, cmd.Dir = e.vars, e.dir
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode(), string(out)
	}
	require.NoError(e.t, err)
	return 0, string(out)
}

// start runs gatekeeper serve and waits until /health answers.
func (e *env) start() *proc {
	e.t.Helper()
	p := e.spawn()
	require.Eventually(e.t, func() bool {
		select {
		case err := <-p.done:
			e.t.Fatalf("gatekeeper exited: %v\n%s", err, p.out)
		default:
		}
		resp, err := http.Get("http://" + e.public + "/health")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, waitFor, tick)
	return p
}

func (e *env) spawn() *proc {
	e.t.Helper()
	p := &proc{e: e, out: &syncBuffer{}, done: make(chan error, 1)}
	p.cmd = exec.Command(binary, "serve", "-c", e.path("config.yaml"), "--log-format", "json")
	p.cmd.Env, p.cmd.Dir = e.vars, e.dir
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	require.NoError(e.t, p.cmd.Start())
	go func() { p.done <- p.cmd.Wait() }()
	e.t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		if e.t.Failed() {
			e.t.Logf("gatekeeper output:\n%s", p.out)
		}
	})
	return p
}

// stop sends SIGTERM and returns how long the process took to exit and its error.
func (p *proc) stop() (time.Duration, error) {
	start := time.Now()
	require.NoError(p.e.t, p.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-p.done:
		return time.Since(start), err
	case <-time.After(20 * time.Second):
		p.e.t.Fatal("gatekeeper did not stop within 20 s")
		return 0, nil
	}
}

// fwd is one auth request: the policy the proxy names, the client IP chain and further
// headers of the original request.
type fwd struct {
	policy, xff string
	headers     map[string]string
	path        string // /verify/<policy> by default
}

// target returns the request path of f.
func (f fwd) target() string {
	if f.path != "" {
		return f.path
	}
	return "/verify/" + f.policy
}

// verify asks the public listener and returns the status.
func (e *env) verify(f fwd) int {
	e.t.Helper()
	status, _ := e.verifyWith(http.DefaultClient, f)
	return status
}

func (e *env) verifyWith(c *http.Client, f fwd) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+e.public+f.target(), nil)
	require.NoError(e.t, err)
	if f.xff != "" {
		req.Header.Set("X-Forwarded-For", f.xff)
	}
	for k, v := range f.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp.StatusCode, string(body)
}

// adminDo calls the admin listener with the token.
func (e *env) adminDo(method, path, body string, token bool) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(method, "http://"+e.admin+path, strings.NewReader(body))
	require.NoError(e.t, err)
	if token {
		req.Header.Set("Authorization", "Bearer "+adminToken)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp.StatusCode, string(raw)
}

// metric returns the value of one series of /metrics, or -1 when it is missing.
func (e *env) metric(series string) float64 {
	e.t.Helper()
	_, body := e.adminDo(http.MethodGet, "/metrics", "", true)
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, series+" ") {
			v, err := strconv.ParseFloat(strings.TrimPrefix(line, series+" "), 64)
			require.NoError(e.t, err)
			return v
		}
	}
	return -1
}

// eventually waits until the forwarded request gets the status.
func (e *env) eventually(f fwd, want int, msg string) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return e.tryVerify(f) == want }, waitFor, tick, msg)
}

// tryVerify is verify for polling: it returns 0 on a transport error instead of failing
// (require must not be called from Eventually's goroutine).
func (e *env) tryVerify(f fwd) int {
	req, err := http.NewRequest(http.MethodGet, "http://"+e.public+f.target(), nil)
	if err != nil {
		return 0
	}
	req.Header.Set("X-Forwarded-For", f.xff)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// decode unmarshals a JSON body.
func decode(t *testing.T, body string, v any) {
	t.Helper()
	require.NoError(t, json.Unmarshal([]byte(body), v), body)
}
