package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/config"
)

// benchSnapshot compiles 100 routes (exact and wildcard hosts, several paths each) with
// a blocklist of 1 M random IPv4 /32 entries and an allow list.
func benchSnapshot(b *testing.B) *Snapshot {
	b.Helper()
	var sb strings.Builder
	sb.WriteString(`version: 1
trusted_proxies: [127.0.0.1]
geoip: {country: /c.mmdb}
lists: {blocklist: [{file: b.txt}], admins: [{file: a.txt}]}
policies:
  baseline:
    - deny: {list: blocklist}
    - deny: {not: {country: [DE, AT, CH]}}
routes:
`)
	for i := range 100 {
		host := fmt.Sprintf("app%d.example.com", i)
		if i%2 == 1 {
			host = fmt.Sprintf("*.svc%d.example.com", i)
		}
		fmt.Fprintf(&sb, `  - name: r%d
    host: "%s"
    path: [/, /api, /admin/area%d]
    rules:
      - {allow: {list: admins, method: [GET, POST]}}
      - use: baseline
      - {allow: {path: [/api/public]}}
      - {allow: {header: {X-Token: {equals: [secret-token-value]}}}}
`, i, host, i)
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
	}, testGeo())
	if err != nil {
		b.Fatal(err)
	}
	return snap
}

func BenchmarkEvaluate(b *testing.B) {
	snap := benchSnapshot(b)
	cases := map[string]*Request{
		"first rule": {IP: ipAdmin, Host: "app42.example.com", Path: "/api/x", Method: "GET"},
		"wildcard, through policy": {
			IP: ipOther, Host: "a.b.svc41.example.com", Path: "/api/public/x", Method: "GET",
		},
		"default deny": {
			IP: ipOther, Host: "app10.example.com", Path: "/admin/area10/x",
			Method: "PUT",
		},
		"no route": {IP: ipOther, Host: "nowhere.test", Path: "/", Method: "GET"},
	}
	for name, r := range cases {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				snap.Evaluate(r)
			}
		})
	}
}

func BenchmarkEvaluate_Parallel(b *testing.B) {
	snap := benchSnapshot(b)
	r := &Request{IP: ipOther, Host: "a.b.svc41.example.com", Path: "/api/public/x", Method: "GET"}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			snap.Evaluate(r)
		}
	})
}
