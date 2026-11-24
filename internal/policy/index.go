package policy

import (
	"cmp"
	"slices"
	"strings"
)

// routeIndex selects a route by host and path with map lookups: exact hosts, wildcard
// suffixes ("*.example.com" is stored as "example.com") and the catch-all "*".
type routeIndex struct {
	exact    map[string]*bucket
	wildcard map[string]*bucket
	any      *bucket
}

// bucket holds the path prefixes of one host pattern, longest first.
type bucket struct {
	entries []bucketEntry
}

type bucketEntry struct {
	prefix string
	route  *Route
}

// add registers route for host pattern and path prefix.
func (ix *routeIndex) add(host, prefix string, route *Route) {
	var b *bucket
	switch {
	case host == "*":
		if ix.any == nil {
			ix.any = &bucket{}
		}
		b = ix.any
	case strings.HasPrefix(host, "*."):
		b = bucketOf(ix.wildcard, host[2:])
	default:
		b = bucketOf(ix.exact, host)
	}
	b.entries = append(b.entries, bucketEntry{prefix: prefix, route: route})
	slices.SortStableFunc(b.entries, func(x, y bucketEntry) int {
		return cmp.Compare(len(y.prefix), len(x.prefix))
	})
}

// bucketOf returns the bucket of key in m, creating it.
func bucketOf(m map[string]*bucket, key string) *bucket {
	b, ok := m[key]
	if !ok {
		b = &bucket{}
		m[key] = b
	}
	return b
}

// find returns the route for host and path: the most specific host pattern that has a
// matching path prefix, and within it the longest prefix. nil if none matches.
func (ix *routeIndex) find(host, path string) *Route {
	if r := ix.exact[host].match(path); r != nil {
		return r
	}
	// Wildcard suffixes from the longest: a.b.example.com tries b.example.com, then
	// example.com, then com.
	for i := range len(host) {
		if host[i] != '.' {
			continue
		}
		if r := ix.wildcard[host[i+1:]].match(path); r != nil {
			return r
		}
	}
	return ix.any.match(path)
}

// match returns the route of the longest prefix of path; nil for a nil bucket.
func (b *bucket) match(path string) *Route {
	if b == nil {
		return nil
	}
	for _, e := range b.entries {
		if hasPathPrefix(path, e.prefix) {
			return e.route
		}
	}
	return nil
}
