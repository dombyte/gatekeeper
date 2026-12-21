package policy

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

// benchSnapshot compiles 100 policies with a blocklist of 1 M random IPv4 /32 entries and
// an allow list.
func benchSnapshot(b *testing.B) *Snapshot {
	b.Helper()
	var sb strings.Builder
	sb.WriteString(`version: 1
trusted_proxies: [127.0.0.1]
geoip: {country: /c.mmdb, asn: /a.mmdb}
lists: {blocklist: [{file: b.txt}], admins: [{file: a.txt}]}
policies:
  baseline:
    - deny: {list: blocklist}
    - deny: {not: {country: [DE, AT, CH]}}
  new-matchers:
    - deny: {header: {User-Agent: {contains: [curl/, Wget/]}}}
    - deny: {asn_org: [Example Hosting GmbH]}
    - allow:
        continent: [EU]
        time: {zone: Europe/Berlin, weekdays: [mon-sun], hours: ["00:00-12:00", "12:00-24:00"]}
`)
	for i := range 100 {
		fmt.Fprintf(&sb, `  r%d:
    - {allow: {list: admins}}
    - use: baseline
    - {allow: {header: {X-Token: {equals: [secret-token-value]}}}}
`, i)
	}
	dir := b.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(path, func(string) string { return "" })
	if err != nil {
		b.Fatal(err)
	}
	r := rand.New(rand.NewPCG(1, 2))
	blocklist := new(bart.Lite)
	for range 1_000_000 {
		u := r.Uint32()
		blocklist.Insert(netip.PrefixFrom(netip.AddrFrom4([4]byte{
			byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u),
		}), 32))
	}
	snap, _, err := Compile(cfg, map[string]*bart.Lite{
		"blocklist": blocklist, "admins": table("192.0.2.0/24"),
	}, Deps{Geo: testGeo(), Clock: util.NewRealClock()})
	if err != nil {
		b.Fatal(err)
	}
	return snap
}

func BenchmarkEvaluate(b *testing.B) {
	snap := benchSnapshot(b)
	token := http.Header{"X-Token": {"secret-token-value"}}
	// A browser behind a proxy sends about 20 headers; header matchers walk them all.
	many := http.Header{}
	for i := range 20 {
		many.Set(fmt.Sprintf("X-Forwarded-Extra-%d", i), "value")
	}
	cases := map[string]struct {
		route string
		req   *Request
	}{
		"first rule":     {"r42", &Request{IP: ipAdmin}},
		"through policy": {"r41", &Request{IP: ipOther, Header: token}},
		"default deny":   {"r10", &Request{IP: ipOther}},
		"unknown policy": {"nowhere", &Request{IP: ipOther}},
		// No X-Token among them: the matcher has to look at every name.
		"20 headers": {"r41", &Request{IP: ipOther, Header: many}},
		// contains, asn_org, continent and time (real clock); allowed at any time.
		"new matchers": {"new-matchers", &Request{
			IP: ipRU, Header: http.Header{"User-Agent": {"Mozilla/5.0"}},
		}},
	}
	for name, c := range cases {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				snap.Evaluate(c.route, c.req)
			}
		})
	}
}

func BenchmarkEvaluate_Parallel(b *testing.B) {
	snap := benchSnapshot(b)
	r := &Request{IP: ipOther, Header: http.Header{"X-Token": {"secret-token-value"}}}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			snap.Evaluate("r41", r)
		}
	})
}
