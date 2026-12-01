package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

// placeParts compiles continent and country.
func (c *compiler) placeParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.Continent != nil {
		n := &node{kind: kindContinent}
		for _, code := range cond.Continent {
			packed, ok := util.PackContinent(code)
			if !ok {
				return nil, fmt.Errorf("continent %q is no continent code", code)
			}
			n.bits = setBit(n.bits, int(packed))
		}
		out = append(out, n)
	}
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
	return out, nil
}

// locationParts compiles region and city.
func (c *compiler) locationParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.Region != nil {
		out = append(out, c.locationNode(func(_ uint16, region, _ string) bool {
			return slices.Contains(cond.Region, region)
		}))
	}
	if cond.City != nil {
		out = append(out, c.cityNode(cond.City))
	}
	return out, nil
}

// asnParts compiles asn and asn_org.
func (c *compiler) asnParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.ASN != nil {
		numbers := slices.Clone([]uint32(cond.ASN))
		slices.Sort(numbers)
		out = append(out, &node{kind: kindASN, numbers: numbers})
	}
	if cond.ASNOrg != nil {
		out = append(out, c.asnOrgNode(cond.ASNOrg))
	}
	return out, nil
}

// asnOrgNode compiles organisation names (case-insensitive, whole names) into the AS
// numbers of the ASN database; a name the database does not know is a warning.
func (c *compiler) asnOrgNode(names []string) *node {
	var numbers []uint32
	for _, name := range names {
		found := c.geo.ASNsOfOrg(name)
		if len(found) == 0 {
			c.warnings = append(c.warnings,
				fmt.Sprintf("asn_org %q is not in the GeoIP ASN database", name))
		}
		numbers = append(numbers, found...)
	}
	slices.Sort(numbers)
	return &node{kind: kindASN, numbers: slices.Compact(numbers)}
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
