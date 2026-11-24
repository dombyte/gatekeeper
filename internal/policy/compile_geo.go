package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

// geoParts compiles country, region, city and asn.
func (c *compiler) geoParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.Country != nil {
		n := &node{kind: kindCountry, bits: make([]uint64, 0, util.CountryCount/64+1)}
		for _, code := range cond.Country {
			packed, ok := util.PackCountry(code)
			if !ok {
				return nil, fmt.Errorf("country %q is no ISO 3166-1 alpha-2 code", code)
			}
			n.bits = setBit(n.bits, util.CountryIndex(packed))
		}
		out = append(out, n)
	}
	if cond.Region != nil {
		out = append(out, c.locationNode(func(_ uint16, region, _ string) bool {
			return slices.Contains(cond.Region, region)
		}))
	}
	if cond.City != nil {
		out = append(out, c.cityNode(cond.City))
	}
	if cond.ASN != nil {
		numbers := slices.Clone([]uint32(cond.ASN))
		slices.Sort(numbers)
		out = append(out, &node{kind: kindASN, numbers: numbers})
	}
	return out, nil
}

// cityNode compiles city names (English, case-insensitive) into a location set; a name
// the database does not know is a warning.
func (c *compiler) cityNode(names []string) *node {
	want := map[string]bool{}
	for _, name := range names {
		want[strings.ToLower(name)] = false
	}
	n := c.locationNode(func(_ uint16, _, city string) bool {
		if _, ok := want[city]; ok {
			want[city] = true
			return true
		}
		return false
	})
	for _, name := range names {
		if !want[strings.ToLower(name)] {
			c.warnings = append(c.warnings,
				fmt.Sprintf("city %q is not in the GeoIP city database", name))
		}
	}
	return n
}

// locationNode returns a node matching the locations for which keep is true.
func (c *compiler) locationNode(keep func(country uint16, region, city string) bool) *node {
	n := &node{kind: kindLocation}
	count := c.geo.LocationCount()
	for id := range count {
		if keep(c.geo.LocationInfo(uint32(id))) { // #nosec G115 -- id < count
			n.bits = setBit(n.bits, id)
		}
	}
	return n
}
