package geoip

import (
	"math/bits"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type network struct {
	prefix string
	value  uint32
}

func buildTable(t *testing.T, networks []network) table {
	t.Helper()
	var b tableBuilder
	for _, n := range networks {
		require.NoError(t, b.add(netip.MustParsePrefix(n.prefix), n.value), n.prefix)
	}
	return b.finish()
}

func TestTable_Lookup(t *testing.T) {
	t.Parallel()
	tb := buildTable(t, []network{
		{"0.0.0.0/8", 1},
		{"10.0.0.0/8", 2},
		{"11.0.0.0/8", 2}, // adjacent, same value: one entry
		{"12.0.0.0/8", 3},
		{"192.0.2.0/24", 0}, // no data: skipped
		{"192.0.2.7/32", 4},
		{"203.0.113.0/25", 5},
		{"255.255.255.255/32", 6},
		{"::/16", 1},
		{"2001:db8::/32", 2},
		{"2001:db9::/48", 3},
		{"2001:db9:1::/48", 3}, // adjacent, same value: one entry
		{"2001:db9:2::1/128", 4},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 5},
	})
	tests := map[string]uint32{
		"0.0.0.0": 1, "0.255.255.255": 1, "1.0.0.0": 0, "9.255.255.255": 0, "10.0.0.0": 2,
		"11.255.255.255": 2, "12.0.0.0": 3, "12.255.255.255": 3, "13.0.0.0": 0,
		"192.0.2.6": 0, "192.0.2.7": 4, "192.0.2.8": 0, "203.0.113.0": 5,
		"203.0.113.127": 5, "203.0.113.128": 0, "255.255.255.254": 0, "255.255.255.255": 6,

		"::": 1, "0:ffff:ffff:ffff:ffff:ffff:ffff:ffff": 1, "1::": 0,
		"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff": 0, "2001:db8::": 2,
		"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff": 2, "2001:db9::": 3,
		"2001:db9:1:ffff:ffff:ffff:ffff:ffff": 3, "2001:db9:2::": 0, "2001:db9:2::1": 4,
		"2001:db9:2::2": 0, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe": 0,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": 5,
	}
	for addr, want := range tests {
		assert.Equal(t, want, tb.lookup(netip.MustParseAddr(addr)), addr)
	}
	assert.Len(t, tb.v4.starts, 10, "a gap is one entry, neighbours with one value share one")
	assert.Len(t, tb.v6.starts, 8)
}

func TestTable_WholeSpace(t *testing.T) {
	t.Parallel()
	tb := buildTable(t, []network{{"0.0.0.0/0", 1}, {"::/0", 2}})
	for _, addr := range []string{"0.0.0.0", "128.0.0.1", "255.255.255.255"} {
		assert.Equal(t, uint32(1), tb.lookup(netip.MustParseAddr(addr)), addr)
	}
	for _, addr := range []string{"::", "8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		assert.Equal(t, uint32(2), tb.lookup(netip.MustParseAddr(addr)), addr)
	}
	assert.Len(t, tb.v4.starts, 1)
	assert.Len(t, tb.v6.starts, 1)
}

func TestTable_Empty(t *testing.T) {
	t.Parallel()
	tb := buildTable(t, nil)
	assert.Zero(t, tb.lookup(netip.MustParseAddr("192.0.2.1")))
	assert.Zero(t, tb.lookup(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")))
}

func TestTable_InvalidAddr(t *testing.T) {
	t.Parallel()
	tb := buildTable(t, []network{{"0.0.0.0/0", 1}, {"::/0", 2}})
	assert.Zero(t, tb.lookup(netip.Addr{}), "not read as ::")
}

// TestTable_Order checks that networks out of order or overlapping fail the build
// instead of producing a table with wrong answers.
func TestTable_Order(t *testing.T) {
	t.Parallel()
	tests := map[string][2]string{
		"before":        {"10.0.0.0/8", "9.0.0.0/8"},
		"same":          {"10.0.0.0/8", "10.0.0.0/8"},
		"inside":        {"10.0.0.0/8", "10.1.0.0/16"},
		"after the end": {"255.255.255.255/32", "255.255.255.255/32"},
		"v6 before":     {"2001:db8::/32", "2001:db7::/32"},
		"v6 inside":     {"2001:db8::/32", "2001:db8:1::/48"},
		"v6 after end":  {"ffff::/16", "ffff:ffff::/32"},
	}
	for name, tt := range tests {
		var b tableBuilder
		require.NoError(t, b.add(netip.MustParsePrefix(tt[0]), 1), name)
		require.Error(t, b.add(netip.MustParsePrefix(tt[1]), 2), name)
		assert.Equal(t, 1, b.networks, name)
	}
}

// TestTable_MatchesBart compares the table with a bart.Table for random networks, at
// every network boundary and at random addresses.
func TestTable_MatchesBart(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	for _, v4 := range []bool{true, false} {
		want := new(bart.Table[uint32])
		var b tableBuilder
		var probes []netip.Addr
		for i, p := range randomNetworks(rng, v4, 5000) {
			v := uint32(i%7) + 1
			want.Insert(p, v)
			require.NoError(t, b.add(p, v))
			first, last := p.Masked().Addr(), lastAddr(p)
			probes = append(probes, first, first.Prev(), last, last.Next())
		}
		tb := b.finish()
		for range 50000 {
			probes = append(probes, randomAddr(rng, v4))
		}
		for _, a := range probes {
			if a.IsValid() {
				v, _ := want.Lookup(a)
				require.Equal(t, v, tb.lookup(a), a.String())
			}
		}
	}
}

// randomNetworks returns up to n random networks, sorted and without overlaps: many in
// one bucket, some across many.
func randomNetworks(rng *rand.Rand, v4 bool, n int) []netip.Prefix {
	var out []netip.Prefix
	for range n {
		a := randomAddr(rng, v4)
		p, _ := a.Prefix(rng.IntN(a.BitLen()-7) + 8)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	kept := out[:0]
	for _, p := range out {
		if len(kept) == 0 || !kept[len(kept)-1].Overlaps(p) {
			kept = append(kept, p)
		}
	}
	return kept
}

// randomAddr returns a random address; IPv6 mostly in 2000::/3 like real data.
func randomAddr(rng *rand.Rand, v4 bool) netip.Addr {
	var b [16]byte
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	if v4 {
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	if rng.IntN(10) > 0 {
		b[0] = 0x20 | b[0]&0x1f
	}
	return netip.AddrFrom16(b)
}

// lastAddr returns the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// BenchmarkTableLookup looks up random addresses in about 5 M IPv4 networks of /20 to
// /24 (smaller where unaligned) that cover the space without gaps.
func BenchmarkTableLookup(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	var tb tableBuilder
	for a, i := uint32(0), uint32(1); ; i++ {
		n := max(20+rng.IntN(5), 32-bits.TrailingZeros32(a))
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{
			byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a),
		}), n)
		if err := tb.add(p, i%100_000+1); err != nil {
			b.Fatal(err)
		}
		if a += 1 << (32 - n); a == 0 {
			break
		}
	}
	t := tb.finish()
	addrs := make([]netip.Addr, 1<<16)
	for i := range addrs {
		addrs[i] = randomAddr(rng, true)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		t.lookup(addrs[i&(len(addrs)-1)])
		i++
	}
}
