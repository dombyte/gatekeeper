package geoip

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
)

// bucketBits is the number of leading address bits of the bucket index: a lookup reads
// the bucket's bounds and searches only its entries (a few dozen for IPv4).
const bucketBits = 16

// Bit sizes of an IPv4 address and of one half of an IPv6 address.
const (
	bits4    = 32
	halfBits = 64
)

// table maps IP addresses to values; 0 means no data. GeoIP networks never overlap, so
// it is a sorted list of ranges per address family instead of a prefix trie (AGENTS.md,
// "Design decisions").
type table struct {
	v4 ranges[addr4]
	v6 ranges[addr6]
}

// lookup returns the value of ip, 0 when it has no data or is not a valid address.
func (t *table) lookup(ip netip.Addr) uint32 {
	switch {
	case ip.Is4():
		return find4(&t.v4, addr4From(ip))
	case ip.Is6():
		return find6(&t.v6, addr6From(ip))
	default:
		return 0
	}
}

// ranges covers the whole address space of one family: entry i holds vals[i] from
// starts[i] up to the address before starts[i+1]. starts[0] is the zero address;
// neighbouring entries have different values (a gap is an entry with value 0).
type ranges[K key[K]] struct {
	starts []K
	vals   []uint32
	// index[b] is the number of entries that start in a bucket before b (one element
	// per bucket plus one).
	index []uint32
}

// key is an address as a number.
type key[K any] interface {
	comparable
	less(o K) bool
	next() K // wraps around to the zero address after the last one
	bucket() uint32
}

// find4 and find6 return the value of the last entry that starts at or before a. The
// entries before index[b] start before a's bucket b and those from index[b+1] on after
// it, so the binary search covers the bucket only; it finds the first entry that starts
// after a, and the one before it is the answer (there is one: starts[0] is the zero
// address). They are written per family: as one generic function, the call to less
// goes through the instantiation's dictionary and costs about 14 ns per lookup.
func find4(r *ranges[addr4], a addr4) uint32 {
	i, j := int(r.index[a.bucket()]), int(r.index[a.bucket()+1])
	for i < j {
		if h := int(uint(i+j) >> 1); a < r.starts[h] {
			j = h
		} else {
			i = h + 1
		}
	}
	return r.vals[i-1]
}

func find6(r *ranges[addr6], a addr6) uint32 {
	i, j := int(r.index[a.bucket()]), int(r.index[a.bucket()+1])
	for i < j {
		if h := int(uint(i+j) >> 1); a.less(r.starts[h]) {
			j = h
		} else {
			i = h + 1
		}
	}
	return r.vals[i-1]
}

// rangeBuilder builds ranges from networks in ascending order without overlap, the
// order of a MaxMind DB tree walk. Its zero value is ready to use.
type rangeBuilder[K key[K]] struct {
	r    ranges[K]
	next K    // first address not covered yet
	full bool // the networks reach the last address
}

// add appends the network from start to end (inclusive) with value v; false when it
// does not start after the previous network.
func (b *rangeBuilder[K]) add(start, end K, v uint32) bool {
	if b.full || start.less(b.next) {
		return false
	}
	if start != b.next {
		b.push(b.next, 0) // gap without data
	}
	b.push(start, v)
	var zero K
	b.next = end.next()
	b.full = b.next == zero
	return true
}

// push appends an entry, unless it continues the previous entry's value.
func (b *rangeBuilder[K]) push(start K, v uint32) {
	if n := len(b.r.vals); n == 0 || b.r.vals[n-1] != v {
		b.r.starts = append(b.r.starts, start)
		b.r.vals = append(b.r.vals, v)
	}
}

// finish covers the rest of the address space and returns the ranges with their index,
// in slices without spare capacity.
func (b *rangeBuilder[K]) finish() ranges[K] {
	if !b.full {
		b.push(b.next, 0)
	}
	r := ranges[K]{
		starts: slices.Clone(b.r.starts), vals: slices.Clone(b.r.vals),
		index: make([]uint32, 1<<bucketBits+1),
	}
	i := 0
	for bucket := range r.index {
		for i < len(r.starts) && int(r.starts[i].bucket()) < bucket {
			i++
		}
		r.index[bucket] = uint32(i) // #nosec G115 -- far fewer than 2^32 entries
	}
	b.r = ranges[K]{}
	return r
}

// tableBuilder builds a table from the networks of a database. Its zero value is ready
// to use.
type tableBuilder struct {
	v4       rangeBuilder[addr4]
	v6       rangeBuilder[addr6]
	networks int // networks with data
}

// add adds network p with value v; a value of 0 (no data) is skipped.
func (t *tableBuilder) add(p netip.Prefix, v uint32) error {
	if v == 0 {
		return nil
	}
	p = p.Masked()
	var ok bool
	if p.Addr().Is4() {
		start := addr4From(p.Addr())
		ok = t.v4.add(start, start|math.MaxUint32>>p.Bits(), v)
	} else {
		start := addr6From(p.Addr())
		ok = t.v6.add(start, start.or(hostMask6(p.Bits())), v)
	}
	if !ok {
		return fmt.Errorf("network %s overlaps or precedes the previous one", p)
	}
	t.networks++
	return nil
}

// finish returns the table.
func (t *tableBuilder) finish() table {
	return table{v4: t.v4.finish(), v6: t.v6.finish()}
}

// addr4 is an IPv4 address as a number.
type addr4 uint32

func addr4From(ip netip.Addr) addr4 {
	b := ip.As4()
	return addr4(binary.BigEndian.Uint32(b[:]))
}

func (a addr4) less(o addr4) bool { return a < o }
func (a addr4) next() addr4       { return a + 1 }
func (a addr4) bucket() uint32    { return uint32(a) >> (bits4 - bucketBits) }

// addr6 is an IPv6 address as a 128-bit number.
type addr6 struct{ hi, lo uint64 }

func addr6From(ip netip.Addr) addr6 {
	b := ip.As16()
	return addr6{hi: binary.BigEndian.Uint64(b[:8]), lo: binary.BigEndian.Uint64(b[8:])}
}

func (a addr6) less(o addr6) bool { return a.hi < o.hi || (a.hi == o.hi && a.lo < o.lo) }

func (a addr6) next() addr6 {
	if a.lo == math.MaxUint64 {
		return addr6{hi: a.hi + 1}
	}
	return addr6{hi: a.hi, lo: a.lo + 1}
}

func (a addr6) bucket() uint32   { return uint32(a.hi >> (halfBits - bucketBits)) }
func (a addr6) or(o addr6) addr6 { return addr6{hi: a.hi | o.hi, lo: a.lo | o.lo} }

// hostMask6 returns the host bits of an IPv6 prefix of the given length.
func hostMask6(bits int) addr6 {
	if bits >= halfBits {
		return addr6{lo: math.MaxUint64 >> (bits - halfBits)}
	}
	return addr6{hi: math.MaxUint64 >> bits, lo: math.MaxUint64}
}
