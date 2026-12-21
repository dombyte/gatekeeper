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

// TestDecisions sends auth requests over HTTP and checks every decision path, including
// the security regressions of the client IP and the policy selection.
func TestDecisions(t *testing.T) {
	e := newEnv(t)
	e.start()
	to := func(policy, xff string) fwd { return fwd{policy: policy, xff: xff} }
	key := map[string]string{"X-Api-Key": apiKey}
	cases := []struct {
		name string
		f    fwd
		want int
	}{
		{"admin from the admin list", to("admin", "192.0.2.10"), 200},
		{"admin, other client", to("admin", "192.0.2.11"), 403},
		{"admin, IPv6 in a /48 of the list", to("admin", "2001:db8:a::5"), 200},
		{"admin, IPv4-mapped IPv6", to("admin", "::ffff:192.0.2.10"), 200},
		{"shop, DE", to("shop", "100.64.1.1"), 200},
		{"shop, AT", to("shop", "100.112.0.1"), 200},
		{"shop, US (not DACH)", to("shop", "198.18.0.1"), 403},
		{"shop, no GeoIP data (not DACH)", to("shop", "192.0.2.200"), 403},
		{"shop, local blocklist", to("shop", "203.0.113.5"), 403},
		{"shop, remote (https) blocklist", to("shop", "198.51.100.66"), 403},
		{"shop, same /24 not listed", to("shop", "198.51.100.67"), 200},
		{"spoofed left XFF entry is ignored", to("shop", "100.64.1.1, 198.18.0.1"), 403},
		{"rightmost untrusted entry is the client", to("shop", "198.18.0.1, 100.64.1.1"), 200},
		{"trusted proxy entries are skipped", to("shop", "100.64.1.1, 127.0.0.1"), 200},
		{"only trusted proxies in X-Forwarded-For", to("shop", "::1, 127.0.0.1"), 403},
		{"missing X-Forwarded-For", to("shop", ""), 403},
		{"unparsable client IP", to("shop", "not-an-ip"), 403},
		{"api key", fwd{policy: "api", xff: "198.18.0.1", headers: key}, 200},
		{"wrong api key", fwd{
			policy: "api", xff: "198.18.0.1",
			headers: map[string]string{"X-Api-Key": apiKey + "x"},
		}, 403},
		{"api key as X_Api_Key does not allow", fwd{
			policy: "api", xff: "198.18.0.1", headers: map[string]string{"X_Api_Key": apiKey},
		}, 403},
		{"header regex", fwd{
			policy: "api", xff: "198.18.0.1", headers: map[string]string{"X-Client": "app/7"},
		}, 200},
		{"no api key", to("api", "198.18.0.1"), 403},
		{"geo: region + city (case-insensitive)", to("geo", "100.64.9.9"), 200},
		{"geo: asn deny before everything", to("geo", "100.112.0.9"), 403},
		{"geo: nothing matches", to("geo", "100.96.0.9"), 403},
		{"public policy", to("public", "198.18.0.1"), 200},
		{"continent", to("places", "100.112.0.1"), 200},
		{"other continent", to("places", "198.18.0.1"), 403},
		{"asn_org deny", to("places", "100.96.0.9"), 403},
		{"no continent data", to("places", "192.0.2.200"), 403},
		{"header contains", fwd{
			policy: "agents", xff: "198.18.0.1",
			headers: map[string]string{"User-Agent": "curl/8.0", "X-Ssl-Client-S-Dn": "CN=a,O=Example"},
		}, 403},
		{"header suffix", fwd{
			policy: "agents", xff: "198.18.0.1",
			headers: map[string]string{"X-Ssl-Client-S-Dn": "CN=a,O=Example"},
		}, 200},
		{"header suffix, other end", fwd{
			policy: "agents", xff: "198.18.0.1",
			headers: map[string]string{"X-Ssl-Client-S-Dn": "CN=a,O=Example,C=DE"},
		}, 403},
		// Every policy is callable, also the building block baseline; the rules of a
		// policy are not.
		{"building block: passes, then default deny", to("baseline", "100.64.1.1"), 403},
		{"building block: blocklist", to("baseline", "203.0.113.5"), 403},
		{"a rule name is no policy", fwd{path: "/verify/baseline/blocklist", xff: "100.64.1.1"}, 404},
		{
			// The original request's host, URI and method play no part: nothing the
			// client gets forwarded can move the decision to another policy.
			"forwarded host, uri and method are ignored", fwd{
				policy: "admin", xff: "198.18.0.1", headers: map[string]string{
					"X-Forwarded-Host": "public.test", "X-Forwarded-Uri": "/verify/public",
					"X-Forwarded-Method": "GET",
				},
			}, 403,
		},
		{"unknown policy", to("nope", "192.0.2.10"), 403},
		{"policy names are case-sensitive", to("ADMIN", "192.0.2.10"), 403},
		{"/verify without a name", fwd{path: "/verify", xff: "192.0.2.10"}, 404},
		{"/verify/ without a name", fwd{path: "/verify/", xff: "192.0.2.10"}, 404},
		{"policy name with a slash", fwd{path: "/verify/admin/x", xff: "192.0.2.10"}, 404},
		{"unknown path", fwd{path: "/admin"}, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, e.verify(c.f))
		})
	}

	status, body := e.verifyWith(http.DefaultClient, to("shop", "198.18.0.1"))
	assert.Equal(t, 403, status)
	assert.Equal(t, "Forbidden\n", body, "a deny names no policy or rule")
}

// TestUntrustedPeer connects from 127.0.0.2, which is not a trusted proxy: even an
// admin's forwarded IP is denied.
func TestUntrustedPeer(t *testing.T) {
	e := newEnv(t)
	e.start()
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	c := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
	status, _ := e.verifyWith(c, fwd{policy: "admin", xff: "192.0.2.10"})
	assert.Equal(t, 403, status)
	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_total{decision="deny",`+
		`endpoint="verify",ip_version="4",reason="untrusted_peer"}`))
}

// TestAdmin covers the admin endpoints, the token, metrics and the decision log.
func TestAdmin(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	e.verify(fwd{
		policy: "shop", xff: "198.18.0.1", headers: map[string]string{"X-Api-Key": apiKey},
	})
	e.verify(fwd{policy: "shop", xff: "100.64.1.1"})

	for _, path := range []string{"/metrics", "/debug/state"} {
		status, _ := e.adminDo(http.MethodGet, path, "", false)
		assert.Equal(t, 401, status, path+" without token")
	}
	status, _ := e.adminDo(http.MethodGet, "/health", "", false)
	assert.Equal(t, 200, status, "/health needs no token")
	status, _ = e.adminDo(http.MethodGet, "/verify/shop", "", true)
	assert.Equal(t, 404, status, "no /verify on the admin listener")

	status, body := e.adminDo(http.MethodPost, "/check",
		`{"policy":"geo","ip":"100.64.1.1"}`, true)
	require.Equal(t, 200, status, body)
	var check struct {
		Allowed     bool
		Reason      string
		Policy, Rule string
		Geo         struct {
			Country, Region, City string
			ASN                   uint32
		}
	}
	decode(t, body, &check)
	assert.True(t, check.Allowed)
	assert.Equal(t, "geo", check.Policy)
	assert.Equal(t, "munich", check.Rule)
	assert.Equal(t, "DE", check.Geo.Country)
	assert.Equal(t, "DE-BY", check.Geo.Region)
	assert.Equal(t, uint32(3320), check.Geo.ASN)
	status, body = e.adminDo(http.MethodPost, "/check",
		`{"policy":"places","ip":"100.96.0.9"}`, true)
	require.Equal(t, 200, status, body)
	assert.JSONEq(t, `{"allowed":false,"reason":"rule","policy":"places","rule":"hoster",`+
		`"geo":{"continent":"EU","country":"DE","region":"DE-HE","city":"frankfurt",`+
		`"asn":64501,"asn_org":"Example Hosting GmbH"}}`, body)
	for at, allowed := range map[string]bool{
		"2026-11-16T09:00:00+01:00": true,  // Monday
		"2026-11-16T07:59:00Z":      true,  // 08:59 in Berlin
		"2026-11-16T18:00:00+01:00": false, // end excluded
		"2026-11-21T10:00:00+01:00": false, // Saturday
	} {
		status, body = e.adminDo(http.MethodPost, "/check",
			`{"policy":"hours","ip":"100.64.1.1","time":"`+at+`"}`, true)
		require.Equal(t, 200, status, body)
		decode(t, body, &check)
		assert.Equal(t, allowed, check.Allowed, at)
	}
	status, _ = e.adminDo(http.MethodPost, "/check",
		`{"policy":"geo","ip":"1.2.3.4","path":"/"}`, true)
	assert.Equal(t, 400, status, "unknown fields (also the removed path) are refused")

	status, body = e.adminDo(http.MethodGet, "/debug/state", "", true)
	require.Equal(t, 200, status)
	for _, secret := range []string{adminToken, apiKey, "query-secret"} {
		assert.NotContains(t, body, secret, "/debug/state leaks a secret")
	}
	var state struct {
		Policies []struct{ Name string }
		Lists  []struct {
			Name     string
			Entries4 int `json:"entries_ipv4"`
		}
		GeoIP []struct{ Kind string }
	}
	decode(t, body, &state)
	assert.Len(t, state.Policies, 9)
	assert.Len(t, state.GeoIP, 3)

	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_total{decision="deny",`+
		`endpoint="verify",ip_version="4",reason="rule"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_rule_matches_total{action="deny",`+
		`policy="shop",rule="baseline/dach"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_requests_by_country_total{country="US",`+
		`decision="deny"}`))
	assert.Equal(t, 1.0, e.metric(`gatekeeper_list_entries{family="ipv4",list="admins"}`))
	assert.Equal(t, 2.0, e.metric(`gatekeeper_list_entries{family="ipv4",list="blocklist"}`))
	assert.Equal(t, 1.0, e.metric("gatekeeper_last_reload_successful"))
	assert.Equal(t, 9.0, e.metric("gatekeeper_policies"))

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
	de := fwd{policy: "shop", xff: "100.64.1.1"}
	us := fwd{policy: "shop", xff: "198.18.0.1"}
	admin := fwd{policy: "admin", xff: "192.0.2.11"}
	require.Equal(t, 200, e.verify(de))
	// Steps run in order on one process; the helpers report on t, so no subtests.
	step := func(name string, f func()) { t.Log("step:", name); f() }

	step("policies file", func() {
		e.write("policies/policies.yaml", e.policies("    - {deny: {cidr: [100.64.1.1/32]}}\n"))
		e.eventually(de, 403, "the new rule is applied")
	})
	step("invalid edit keeps the running state", func() {
		failures := e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`)
		e.write("policies/policies.yaml", "policies: {x: [{allw: always}]}\n")
		require.Eventually(t, func() bool {
			return e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`) >
				failures
		}, waitFor, tick)
		assert.Equal(t, 0.0, e.metric("gatekeeper_last_reload_successful"))
		assert.Equal(t, 403, e.verify(de), "the last good state still decides")
		assert.Equal(t, 200, e.verify(fwd{policy: "admin", xff: "192.0.2.10"}))
		e.write("policies/policies.yaml", e.policies(""))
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
		probe := fwd{policy: "shop", xff: "198.51.100.77"}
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
	blocked := fwd{policy: "shop", xff: "198.51.100.66"}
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
			e.write("policies/policies.yaml", "policies: {x: [{allow: {lisst: admins}}]}\n")
		},
		"broken list": func(e *env) { e.write("lists/admins.txt", "nope\n") },
		"removed routes": func(e *env) {
			e.write("policies/policies.yaml", "routes: [{name: x, host: a.test, rules: "+
				"[{allow: always}]}]\n")
		},
		"missing GeoIP file": func(e *env) {
			require.NoError(t, os.Remove(e.path("geo/GeoLite2-ASN.mmdb")))
		},
		"unset variable": func(e *env) {
			e.vars = []string{"SSL_CERT_FILE=" + e.path("ca.pem"), "E2E_ADMIN_TOKEN=x"}
		},
	}
	want := map[string]string{
		"unknown key": "lisst", "broken list": "line 1", "missing GeoIP file": "ASN",
		"removed routes": "routes: unknown key",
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
	_, err = conn.Write([]byte("GET /verify/shop HTTP/1.1\r\nHost: x\r\n")) // headers never end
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
		"POLICY", "admin", "shop", "baseline/blocklist", "drop.txt (not checked)",
	} {
		assert.Contains(t, out, s)
	}
	assert.NotContains(t, out, "query-secret", "validate prints URLs without their query")
	code, out = e.run("check", "--policy", "shop", "--ip", "100.64.1.1")
	assert.Equal(t, 0, code, out)
	code, out = e.run("check", "--policy", "shop", "--ip", "198.18.0.1")
	assert.Equal(t, 2, code, out)
	code, out = e.run("check", "--policy", "api", "--ip", "198.18.0.1",
		"--header", "X-Api-Key="+apiKey)
	assert.Equal(t, 0, code, out)
	code, out = e.run("check", "--policy", "hours", "--ip", "100.64.1.1",
		"--time", "2026-11-16T09:00:00+01:00")
	assert.Equal(t, 0, code, out)
	code, out = e.run("check", "--policy", "hours", "--ip", "100.64.1.1",
		"--time", "2026-11-15T09:00:00+01:00")
	assert.Equal(t, 2, code, "Sunday: "+out)
	code, out = e.run("check", "--policy", "hours", "--ip", "100.64.1.1", "--time", "noon")
	assert.Equal(t, 1, code, "an invalid time: "+out)
	code, out = e.run("check", "--ip", "198.18.0.1")
	assert.Equal(t, 1, code, "--policy is required: "+out)
	code, out = e.run("check", "--policy", "shop", "--ip", "100.64.1.1", "--host", "x")
	assert.Equal(t, 1, code, "--host is gone: "+out)
	code, _ = e.run("healthcheck")
	assert.Equal(t, 1, code, "nothing is running")
	e.start()
	code, out = e.run("healthcheck")
	assert.Equal(t, 0, code, out)
	code, out = e.run("version")
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "gatekeeper")
}
