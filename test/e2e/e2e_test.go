//go:build e2e

package e2e

import (
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/geoip/geoiptest"
)

// TestDecisions sends forwarded requests over HTTP and checks every decision path,
// including the security regressions of the request normalisation.
func TestDecisions(t *testing.T) {
	e := newEnv(t)
	e.start()
	get := func(xff, host, uri string) fwd {
		return fwd{xff: xff, host: host, uri: uri, method: "GET"}
	}
	key := map[string]string{"X-Api-Key": apiKey}
	cases := []struct {
		name string
		f    fwd
		want int
	}{
		{"admin from the admin list", get("192.0.2.10", "admin.test", "/admin/users"), 200},
		{"admin path, other client", get("192.0.2.11", "admin.test", "/admin"), 403},
		{"admin, IPv6 in a /48 of the list", get("2001:db8:a::5", "admin.test", "/admin"), 200},
		{"admin, IPv4-mapped IPv6", get("::ffff:192.0.2.10", "admin.test", "/admin"), 200},
		{
			"segment boundary: /administrator is not /admin",
			get("192.0.2.10", "admin.test", "/administrator"), 403,
		},
		{"other path of the host falls back to *", get("198.18.0.1", "admin.test", "/public/x"), 200},
		{"no route", get("192.0.2.10", "admin.test", "/other"), 403},
		{"shop, DE", get("100.64.1.1", "shop.test", "/"), 200},
		{"shop, AT", get("100.112.0.1", "shop.test", "/"), 200},
		{"shop, US (not DACH)", get("198.18.0.1", "shop.test", "/"), 403},
		{"shop, no GeoIP data (not DACH)", get("192.0.2.200", "shop.test", "/"), 403},
		{"shop, local blocklist", get("203.0.113.5", "shop.test", "/"), 403},
		{"shop, remote (https) blocklist", get("198.51.100.66", "shop.test", "/"), 403},
		{"shop, same /24 not listed", get("198.51.100.67", "shop.test", "/"), 200},
		{"wildcard host, any depth", get("100.64.1.1", "a.b.shop.test", "/"), 200},
		{"host case, port and trailing dot", get("100.64.1.1", "SHOP.Test.:443", "/"), 200},
		{
			"spoofed left XFF entry is ignored",
			get("100.64.1.1, 198.18.0.1", "shop.test", "/"), 403,
		},
		{
			"rightmost untrusted entry is the client",
			get("198.18.0.1, 100.64.1.1", "shop.test", "/"), 200,
		},
		{
			"trusted proxy entries are skipped",
			get("100.64.1.1, 127.0.0.1", "shop.test", "/"), 200,
		},
		{"api key allows POST", fwd{
			xff: "198.18.0.1", host: "api.test", uri: "/orders",
			method: "POST", headers: key,
		}, 200},
		{"wrong api key", fwd{
			xff: "198.18.0.1", host: "api.test", uri: "/orders",
			method: "POST", headers: map[string]string{"X-Api-Key": apiKey + "x"},
		}, 403},
		{"read-only GET", get("198.18.0.1", "api.test", "/orders"), 200},
		{"method is upper-cased", fwd{
			xff: "198.18.0.1", host: "api.test", uri: "/x",
			method: "get",
		}, 200},
		{"internal denied", get("198.18.0.1", "api.test", "/internal/x"), 403},
		{"query is not part of the path", get("198.18.0.1", "api.test", "/internal?x=/ok"), 403},
		{"query cannot fake a path", get("198.18.0.1", "api.test", "/ok?/internal"), 200},
		{"dot-dot is a bad request", get("198.18.0.1", "api.test", "/x/../internal"), 403},
		{"dot-dot out of internal", get("198.18.0.1", "api.test", "/internal/../x"), 403},
		{"encoded dot-dot", get("198.18.0.1", "api.test", "/%2e%2e/internal"), 403},
		{
			"dot-dot hidden by a path parameter",
			get("198.18.0.1", "api.test", "/internal/..;x/.."), 403,
		},
		{"raw fragment is a bad request", get("198.18.0.1", "api.test", "/ok#/../internal"), 403},
		{"double-encoded letter", get("198.18.0.1", "api.test", "/%2569nternal"), 403},
		{
			"double encoding is a bad request",
			get("198.18.0.1", "api.test", "/a/%252e%252e/x"), 403,
		},
		{"path parameters removed", get("198.18.0.1", "api.test", "/internal;jsessionid=1"), 403},
		{"interior repeated slashes collapsed", get("198.18.0.1", "api.test", "/internal//x"), 403},
		{"leading // is a bad request", get("198.18.0.1", "api.test", "//internal"), 403},
		// A leading // used to collapse to /public and reach the open route; now denied.
		{"leading // network-path reference", get("198.18.0.1", "other.test", "//public"), 403},
		{"backslash is a bad request", get("198.18.0.1", "api.test", `/x\..\internal`), 403},
		{
			"absolute URI is a bad request",
			get("198.18.0.1", "api.test", "http://api.test/x"), 403,
		},
		{"case-sensitive paths", get("198.18.0.1", "api.test", "/INTERNAL"), 200},
		{"geo: region + city (case-insensitive)", get("100.64.9.9", "geo.test", "/"), 200},
		{"geo: asn deny before everything", get("100.112.0.9", "geo.test", "/u/1"), 403},
		{"geo: path_regex", get("100.96.0.9", "geo.test", "/u/42"), 200},
		{"geo: nothing matches", get("100.96.0.9", "geo.test", "/u/x"), 403},
		{"allowed client (reference)", get("100.64.1.1", "shop.test", "/x/y"), 200},
		{"segment ending in a dot", get("100.64.1.1", "shop.test", "/x./y"), 403},
		{"segment ending in a space", get("100.64.1.1", "shop.test", "/x%20/y"), 403},
		{"invalid UTF-8", get("100.64.1.1", "shop.test", "/x/%c0%ae%c0%ae/y"), 403},
		{"empty host label", get("100.64.1.1", ".shop.test", "/"), 403},
		{"client behind a trusted proxy", get("100.64.1.1, 127.0.0.1", "shop.test", "/"), 200},
		{"only trusted proxies in X-Forwarded-For", get("::1, 127.0.0.1", "shop.test", "/"), 403},
		{"missing X-Forwarded-For", get("", "shop.test", "/"), 403},
		{"unparsable client IP", get("not-an-ip", "shop.test", "/"), 403},
		{"missing host", get("100.64.1.1", "", "/"), 403},
		{"missing URI", get("100.64.1.1", "shop.test", ""), 403},
		{"missing method", fwd{xff: "100.64.1.1", host: "shop.test", uri: "/"}, 403},
		{"named route without host", fwd{
			xff: "192.0.2.10", uri: "/x", method: "GET",
			path: "/verify/admin",
		}, 200},
		{"named route ignores the host", fwd{
			xff: "198.18.0.1", host: "shop.test", uri: "/",
			method: "GET", path: "/verify/admin",
		}, 403},
		{"unknown named route", fwd{
			xff: "192.0.2.10", uri: "/", method: "GET",
			path: "/verify/nope",
		}, 403},
		{"/verify/ without a name", fwd{path: "/verify/"}, 404},
		{"unknown path", fwd{path: "/admin"}, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, e.verify(c.f))
		})
	}

	status, body := e.verifyWith(http.DefaultClient, get("198.18.0.1", "shop.test", "/"))
	assert.Equal(t, 403, status)
	assert.Equal(t, "Forbidden\n", body, "a deny names no route or rule")
}

// TestUntrustedPeer connects from 127.0.0.2, which is not a trusted proxy: even an
// admin's forwarded IP is denied.
func TestUntrustedPeer(t *testing.T) {
	e := newEnv(t)
	e.start()
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	c := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
	status, _ := e.verifyWith(c, fwd{
		xff: "192.0.2.10", host: "admin.test", uri: "/admin",
		method: "GET",
	})
	assert.Equal(t, 403, status)
	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_total{decision="deny",`+
		`endpoint="verify",ip_version="4",reason="untrusted_peer"}`))
}

// TestAdmin covers the admin endpoints, the token, metrics and the decision log.
func TestAdmin(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	e.verify(fwd{
		xff: "198.18.0.1", host: "shop.test", uri: "/", method: "GET",
		headers: map[string]string{"X-Api-Key": apiKey},
	})
	e.verify(fwd{xff: "100.64.1.1", host: "shop.test", uri: "/", method: "GET"})

	for _, path := range []string{"/metrics", "/debug/state"} {
		status, _ := e.adminDo(http.MethodGet, path, "", false)
		assert.Equal(t, 401, status, path+" without token")
	}
	status, _ := e.adminDo(http.MethodGet, "/health", "", false)
	assert.Equal(t, 200, status, "/health needs no token")
	status, _ = e.adminDo(http.MethodGet, "/verify", "", true)
	assert.Equal(t, 404, status, "no /verify on the admin listener")

	status, body := e.adminDo(http.MethodPost, "/check",
		`{"ip":"100.64.1.1","host":"geo.test","path":"/"}`, true)
	require.Equal(t, 200, status, body)
	var check struct {
		Allowed     bool
		Reason      string
		Route, Rule string
		Geo         struct {
			Country, Region, City string
			ASN                   uint32
		}
	}
	decode(t, body, &check)
	assert.True(t, check.Allowed)
	assert.Equal(t, "geo", check.Route)
	assert.Equal(t, "munich", check.Rule)
	assert.Equal(t, "DE", check.Geo.Country)
	assert.Equal(t, "DE-BY", check.Geo.Region)
	assert.Equal(t, uint32(3320), check.Geo.ASN)
	status, _ = e.adminDo(http.MethodPost, "/check", `{"ip":"1.2.3.4","bogus":1}`, true)
	assert.Equal(t, 400, status, "unknown fields are refused")

	status, body = e.adminDo(http.MethodGet, "/debug/state", "", true)
	require.Equal(t, 200, status)
	for _, secret := range []string{adminToken, apiKey, "query-secret"} {
		assert.NotContains(t, body, secret, "/debug/state leaks a secret")
	}
	var state struct {
		Routes []struct{ Name string }
		Lists  []struct {
			Name     string
			Entries4 int `json:"entries_ipv4"`
		}
		GeoIP []struct{ Kind string }
	}
	decode(t, body, &state)
	assert.Len(t, state.Routes, 5)
	assert.Len(t, state.GeoIP, 3)

	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_total{decision="deny",`+
		`endpoint="verify",ip_version="4",reason="rule"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_rule_matches_total{action="deny",`+
		`route="shop",rule="baseline/dach"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_by_country_total{country="US",`+
		`decision="deny"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_list_entries{family="ipv4",list="admins"}`))
	assert.Equal(t, 2.0, e.metric(`gatekeeper_list_entries{family="ipv4",list="blocklist"}`))
	assert.Equal(t, 1.0, e.metric("gatekeeper_last_reload_successful"))
	assert.Equal(t, 5.0, e.metric("gatekeeper_routes"))

	_, err := p.stop()
	require.NoError(t, err)
	logs := p.out.String()
	assert.Contains(t, logs, `"decision":"deny"`)
	assert.Contains(t, logs, `"ip":"198.18.0.0"`, "log.ip: truncate keeps the /24")
	assert.NotContains(t, logs, "198.18.0.1")
	for _, secret := range []string{adminToken, apiKey, "query-secret"} {
		assert.NotContains(t, logs, secret, "the log leaks a secret")
	}
}

// TestHotReload edits the configuration, a list and a GeoIP file of a running process.
func TestHotReload(t *testing.T) {
	e := newEnv(t)
	e.start()
	de := fwd{xff: "100.64.1.1", host: "shop.test", uri: "/", method: "GET"}
	us := fwd{xff: "198.18.0.1", host: "shop.test", uri: "/", method: "GET"}
	admin := fwd{xff: "192.0.2.11", host: "admin.test", uri: "/admin", method: "GET"}
	require.Equal(t, 200, e.verify(de))
	// Steps run in order on one process; the helpers report on t, so no subtests.
	step := func(name string, f func()) { t.Log("step:", name); f() }

	step("routes file", func() {
		e.write("policies/routes.yaml", e.routes("      - {deny: {cidr: [100.64.1.1/32]}}\n"))
		e.eventually(de, 403, "the new rule is applied")
	})
	step("invalid edit keeps the running state", func() {
		failures := e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`)
		e.write("policies/routes.yaml", "routes: [{name: x, hots: y}]\n")
		require.Eventually(t, func() bool {
			return e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`) >
				failures
		}, waitFor, tick)
		assert.Equal(t, 0.0, e.metric("gatekeeper_last_reload_successful"))
		assert.Equal(t, 403, e.verify(de), "the last good state still decides")
		assert.Equal(t, 200, e.verify(fwd{
			xff: "192.0.2.10", host: "admin.test",
			uri: "/admin", method: "GET",
		}))
		e.write("policies/routes.yaml", e.routes(""))
		e.eventually(de, 200, "the fixed file is applied")
		assert.Equal(t, 1.0, e.metric("gatekeeper_last_reload_successful"))
	})
	step("list file", func() {
		require.Equal(t, 403, e.verify(admin))
		e.write("lists/admins.txt", "192.0.2.10\n192.0.2.11\n")
		e.eventually(admin, 200, "the new list entry is applied")
	})
	step("broken list keeps the last good list", func() {
		failures := e.metric(`gatekeeper_reloads_total{result="failure",trigger="list"}`)
		e.write("lists/admins.txt", "192.0.2.10\nnot an address\n")
		require.Eventually(t, func() bool {
			return e.metric(`gatekeeper_reloads_total{result="failure",trigger="list"}`) >
				failures
		}, waitFor, tick)
		assert.Equal(t, 200, e.verify(admin), "a failed list never becomes empty")
	})
	step("GeoIP file, while the list is still broken", func() {
		require.Equal(t, 403, e.verify(us))
		failures := e.metric(`gatekeeper_reloads_total{result="failure",trigger="geoip"}`)
		nets := append([]geoiptest.Network{}, geoNets...)
		nets[3].Country = "CH"
		e.copyGeo("GeoLite2-Country", nets)
		require.Eventually(t, func() bool {
			return e.metric(`gatekeeper_reloads_total{result="failure",trigger="geoip"}`) >
				failures
		}, waitFor, tick)
		assert.Equal(t, 403, e.verify(us), "all or nothing: the broken list blocks the reload")
		e.write("lists/admins.txt", "192.0.2.10\n192.0.2.11\n")
		e.eventually(us, 200, "with the list fixed, the new country data is applied")
	})
	step("restart-only setting", func() {
		e.write("config.yaml", e.mainConfig("90s"))
		require.Eventually(t, func() bool {
			return e.metric("gatekeeper_restart_required") == 1
		}, waitFor, tick)
		assert.Equal(t, 200, e.verify(us), "still serving")
	})
	step("remote list via POST /reload", func() {
		probe := fwd{xff: "198.51.100.77", host: "shop.test", uri: "/", method: "GET"}
		require.Equal(t, 200, e.verify(probe))
		e.remote.set("198.51.100.66\n198.51.100.77\n")
		status, body := e.adminDo(http.MethodPost, "/reload", "", true)
		require.Equal(t, 200, status, body)
		e.eventually(probe, 403, "the refetched list is applied")
	})
}

// TestRemoteListCache restarts gatekeeper while the list server is down: the cached
// copy keeps the blocklist closed.
func TestRemoteListCache(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	blocked := fwd{xff: "198.51.100.66", host: "shop.test", uri: "/", method: "GET"}
	require.Equal(t, 403, e.verify(blocked))
	_, err := p.stop()
	require.NoError(t, err)
	e.remote.srv.Close()

	p = e.start()
	assert.Equal(t, 403, e.verify(blocked), "the cache is used when the fetch fails")
	assert.Contains(t, p.out.String(), "using the cached copy")

	_, err = p.stop()
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(e.path("cache")))
	code, out := e.run("serve")
	assert.Equal(t, 1, code, "no data and no cache: startup fails")
	assert.Contains(t, out, "drop.txt")
	assert.NotContains(t, out, "query-secret", "the URL is logged without its query")
}

// TestStartupFailures: a configuration or list that cannot be loaded completely stops
// the process before it listens.
func TestStartupFailures(t *testing.T) {
	cases := map[string]func(e *env){
		"unknown key": func(e *env) {
			e.write("policies/routes.yaml", "routes: [{name: x, host: a, rules: [{allow: "+
				"{lisst: admins}}]}]\n")
		},
		"broken list": func(e *env) { e.write("lists/admins.txt", "nope\n") },
		"missing GeoIP file": func(e *env) {
			require.NoError(t, os.Remove(e.path("geo/GeoLite2-ASN.mmdb")))
		},
		"unset variable": func(e *env) {
			e.vars = []string{"SSL_CERT_FILE=" + e.path("ca.pem"), "E2E_ADMIN_TOKEN=x"}
		},
	}
	want := map[string]string{
		"unknown key": "lisst", "broken list": "line 1", "missing GeoIP file": "ASN",
		"unset variable": "E2E_API_KEY",
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			breakIt(e)
			start := time.Now()
			code, out := e.run("serve")
			assert.Equal(t, 1, code)
			assert.Contains(t, out, want[name])
			assert.Less(t, time.Since(start), 10*time.Second)
			conn, err := net.DialTimeout("tcp", e.public, 200*time.Millisecond)
			if err == nil {
				conn.Close()
				t.Error("the public port was opened")
			}
		})
	}
}

// TestShutdown: SIGTERM drains and ends the process with exit 0, while a slow client
// holds a connection.
func TestShutdown(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	conn, err := net.Dial("tcp", e.public)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET /verify HTTP/1.1\r\nHost: x\r\n")) // headers never end
	require.NoError(t, err)
	took, err := p.stop()
	assert.NoError(t, err, "exit code 0")
	assert.Less(t, took, 12*time.Second, "drained within the deadline")
	assert.Contains(t, p.out.String(), "shutting down")
	_, err = http.Get("http://" + e.public + "/health")
	assert.Error(t, err, "the listener is closed")
}

// TestCLI covers validate, check, healthcheck and version.
func TestCLI(t *testing.T) {
	e := newEnv(t)
	code, out := e.run("validate")
	assert.Equal(t, 0, code, out)
	for _, s := range []string{
		"admin.test", "*.shop.test", "baseline/blocklist",
		"drop.txt (not checked)",
	} {
		assert.Contains(t, out, s)
	}
	assert.NotContains(t, out, "query-secret", "validate prints URLs without their query")
	code, out = e.run("check", "--ip", "100.64.1.1", "--host", "shop.test")
	assert.Equal(t, 0, code, out)
	code, out = e.run("check", "--ip", "198.18.0.1", "--host", "shop.test")
	assert.Equal(t, 2, code, out)
	code, out = e.run("check", "--ip", "198.18.0.1", "--host", "api.test", "--method",
		"POST", "--header", "X-Api-Key="+apiKey)
	assert.Equal(t, 0, code, out)
	code, _ = e.run("healthcheck")
	assert.Equal(t, 1, code, "nothing is running")
	e.start()
	code, out = e.run("healthcheck")
	assert.Equal(t, 0, code, out)
	code, out = e.run("version")
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "gatekeeper")
}
