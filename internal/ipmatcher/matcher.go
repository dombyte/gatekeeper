package ipmatcher

import (

	"net/netip"

	"github.com/gaissmai/bart"
)

// Matcher provides IP matching functionality using bart.Lite
type Matcher struct {
	list *bart.Lite
}

// NewMatcher creates a new IP matcher from a bart.Lite
func NewMatcher(list *bart.Lite) *Matcher {
	return &Matcher{
		list: list,
	}
}

// NewMatcherFromEntries creates a new IP matcher from a list of IP entries
func NewMatcherFromEntries(entries []string) (*Matcher, error) {
	// Build the list immutably using InsertPersist
	l := &bart.Lite{}
	for _, entry := range entries {
		// Parse the entry
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			// Try parsing as just an IP
			addr, parseErr := netip.ParseAddr(entry)
			if parseErr != nil {
				continue // Skip invalid entries
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		l = l.InsertPersist(prefix)
	}
	return NewMatcher(l), nil
}

// Contains checks if an IP is in the list
func (m *Matcher) Contains(ip netip.Addr) bool {
	return m.list.Contains(ip)
}

// Size returns the number of entries in the list
func (m *Matcher) Size() int {
	return m.list.Size()
}

// Clone creates a copy of the matcher
func (m *Matcher) Clone() *Matcher {
	return &Matcher{
		list: m.list.Clone(),
	}
}

// List returns the underlying bart.Lite
func (m *Matcher) List() *bart.Lite {
	return m.list
}
