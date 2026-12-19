// Package geoip loads MaxMind DB files (MaxMind GeoLite2/GeoIP2, DB-IP Lite) into range
// tables: country codes, city locations and AS numbers. The files are read once per
// change and closed; a lookup is a binary search within one bucket, without allocation.
package geoip

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Database kinds.
const (
	KindCountry = "country"
	KindCity    = "city"
	KindASN     = "asn"
)

var (
	// ErrWrongType is returned for a file whose database type does not match its key.
	ErrWrongType = errors.New("geoip: wrong database type")
	// ErrNoNetworks is returned for a file without usable networks.
	ErrNoNetworks = errors.New("geoip: no networks with data")
)

// Info describes a loaded database.
type Info struct {
	// Kind is KindCountry, KindCity or KindASN.
	Kind string `json:"kind"`
	// Path is the file.
	Path string `json:"path"`
	// DatabaseType is the type from the file's metadata, e.g. GeoLite2-City.
	DatabaseType string `json:"database_type"`
	// BuildTime is the build date from the file's metadata.
	BuildTime time.Time `json:"build_time"`
	// Networks is the number of networks in the table.
	Networks int `json:"networks"`
}

// Location is one distinct place of a City database.
type Location struct {
	// Country is the packed country code (util.PackCountry), 0 if unknown.
	Country uint16
	// Continent is the packed continent code (util.PackContinent), 0 if unknown.
	Continent uint8
	// Region is the ISO 3166-2 code of the first subdivision (DE-BY), or "".
	Region string
	// City is the lowercased English city name, or "".
	City string
}

// CountryDB maps networks to places: the packed country and continent (packPlace).
type CountryDB struct {
	table table
	info  Info
}

// place is the value of a Country table: a packed country (util.PackCountry) and a
// packed continent (util.PackContinent), each 0 when unknown.
type place struct {
	country   uint16
	continent uint8
}

// packPlace and unpackPlace fit a place into the uint32 of the record cache.
func packPlace(p place) uint32 { return uint32(p.country) | uint32(p.continent)<<16 }

func unpackPlace(v uint32) place {
	return place{country: uint16(v), continent: uint8(v >> 16)} //nolint:mnd // see packPlace
}

// CityDB maps networks to locations. The table holds location ID + 1 (0 is no data).
type CityDB struct {
	table     table
	locations []Location
	info      Info
}

// ASNDB maps networks to AS numbers and AS numbers to their organisation.
type ASNDB struct {
	table table
	// orgs holds the AS numbers with an organisation name, sorted by number.
	orgs []asOrg
	info Info
}

// asOrg is an AS number and its organisation name.
type asOrg struct {
	asn uint32
	org string
}

// countryRecord holds the fields read from Country and City records.
type countryRecord struct {
	Continent struct {
		Code string `maxminddb:"code"`
	} `maxminddb:"continent"`
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

// code returns the packed country, falling back to the registered country (anycast and
// some provider networks have only that).
func (r *countryRecord) code() uint16 {
	if c, ok := util.PackCountry(r.Country.ISOCode); ok {
		return c
	}
	c, _ := util.PackCountry(r.RegisteredCountry.ISOCode)
	return c
}

// place returns the packed country and continent of the record.
func (r *countryRecord) place() place {
	continent, _ := util.PackContinent(r.Continent.Code)
	return place{country: r.code(), continent: continent}
}

// cityRecord holds the fields read from City records.
type cityRecord struct {
	countryRecord
	Subdivisions []struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names struct {
			EN string `maxminddb:"en"`
		} `maxminddb:"names"`
	} `maxminddb:"city"`
}

// location returns the record's location.
func (r *cityRecord) location() Location {
	p := r.place()
	loc := Location{
		Country: p.country, Continent: p.continent, City: strings.ToLower(r.City.Names.EN),
	}
	if len(r.Subdivisions) > 0 && r.Subdivisions[0].ISOCode != "" && loc.Country != 0 {
		loc.Region = util.UnpackCountry(loc.Country) + "-" + r.Subdivisions[0].ISOCode
	}
	return loc
}

// offsetCache maps the data offset of a record to its decoded value.
type offsetCache map[uintptr]uint32

// asnRecord holds the fields read from ASN records.
type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// LoadCountry builds the country table from the Country (or City) database at path.
func LoadCountry(path string) (*CountryDB, error) {
	var tb tableBuilder
	info, err := build(path, KindCountry, func(res maxminddb.Result, cache offsetCache) error {
		v, err := decodeCached(res, cache, func() (uint32, error) {
			var rec countryRecord
			err := res.Decode(&rec)
			return packPlace(rec.place()), err
		})
		if err != nil {
			return err
		}
		return tb.add(res.Prefix(), v)
	})
	if err != nil {
		return nil, err
	}
	info.Networks = tb.networks
	return &CountryDB{table: tb.finish(), info: info}, checkNetworks(info)
}

// LoadCity builds the location table from the City database at path.
func LoadCity(path string) (*CityDB, error) {
	db := &CityDB{}
	var tb tableBuilder
	index := map[Location]uint32{}
	info, err := build(path, KindCity, func(res maxminddb.Result, cache offsetCache) error {
		id, err := decodeCached(res, cache, func() (uint32, error) {
			var rec cityRecord
			if err := res.Decode(&rec); err != nil {
				return 0, err
			}
			return db.locationID(index, rec.location()), nil
		})
		if err != nil {
			return err
		}
		return tb.add(res.Prefix(), id+1)
	})
	if err != nil {
		return nil, err
	}
	db.table, db.info = tb.finish(), info
	db.info.Networks = tb.networks
	return db, checkNetworks(db.info)
}

// locationID returns the ID of loc, adding it when new.
func (d *CityDB) locationID(index map[Location]uint32, loc Location) uint32 {
	if id, ok := index[loc]; ok {
		return id
	}
	id := uint32(len(d.locations)) // #nosec G115 -- far fewer than 2^32 locations
	d.locations = append(d.locations, loc)
	index[loc] = id
	return id
}

// LoadASN builds the AS number table from the ASN database at path.
func LoadASN(path string) (*ASNDB, error) {
	var tb tableBuilder
	orgs := map[uint32]string{}
	info, err := build(path, KindASN, func(res maxminddb.Result, cache offsetCache) error {
		n, err := decodeCached(res, cache, func() (uint32, error) {
			var rec asnRecord
			err := res.Decode(&rec)
			if err == nil && rec.Number != 0 && rec.Org != "" {
				orgs[rec.Number] = rec.Org
			}
			return rec.Number, err
		})
		if err != nil {
			return err
		}
		return tb.add(res.Prefix(), n)
	})
	if err != nil {
		return nil, err
	}
	info.Networks = tb.networks
	return &ASNDB{table: tb.finish(), orgs: sortOrgs(orgs), info: info}, checkNetworks(info)
}

// sortOrgs returns the organisations sorted by AS number.
func sortOrgs(orgs map[uint32]string) []asOrg {
	out := make([]asOrg, 0, len(orgs))
	for n, org := range orgs {
		out = append(out, asOrg{asn: n, org: org})
	}
	slices.SortFunc(out, func(a, b asOrg) int { return compareASN(a, b.asn) })
	return out
}

// compareASN orders an organisation by its AS number.
func compareASN(o asOrg, asn uint32) int { return cmp.Compare(o.asn, asn) }

// build reads the database at path, checks its type and calls insert for every network
// with data. Records shared by many networks are decoded once (cache by data offset).
// The file is read into memory, not mapped: an updater that rewrites it in place would
// crash a mapping process (SIGBUS) or feed it half-written data.
func build(path, kind string, insert func(maxminddb.Result, offsetCache) error) (Info, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- GeoIP files are chosen by the operator
	if err != nil {
		return Info{}, fmt.Errorf("geoip: read %s: %w", path, err)
	}
	r, err := maxminddb.OpenBytes(data)
	if err != nil {
		return Info{}, fmt.Errorf("geoip: open %s: %w", path, err)
	}
	defer func() { _ = r.Close() }()
	info := Info{
		Kind: kind, Path: path, DatabaseType: r.Metadata.DatabaseType,
		BuildTime: time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC(),
	} // #nosec G115 -- epoch seconds
	if !matchesKind(info.DatabaseType, kind) {
		return Info{}, fmt.Errorf("%w: %s is %q, not a %s database", ErrWrongType, path,
			info.DatabaseType, kind)
	}
	cache := offsetCache{}
	for res := range r.Networks() {
		if err := res.Err(); err != nil {
			return Info{}, fmt.Errorf("geoip: read %s: %w", path, err)
		}
		if err := insert(res, cache); err != nil {
			return Info{}, fmt.Errorf("geoip: decode %s: %w", path, err)
		}
	}
	return info, nil
}

// decodeCached returns the value for the record of res, decoding it only the first time
// its offset is seen.
func decodeCached(res maxminddb.Result, cache offsetCache,
	decode func() (uint32, error),
) (uint32, error) {
	off := res.Offset()
	if v, ok := cache[off]; ok {
		return v, nil
	}
	v, err := decode()
	if err != nil {
		return 0, err
	}
	cache[off] = v
	return v, nil
}

// matchesKind reports whether a database type (GeoLite2-City, DBIP-Country-Lite, …)
// provides kind. A City database also provides countries.
func matchesKind(dbType, kind string) bool {
	t := strings.ToLower(dbType)
	switch kind {
	case KindCountry:
		return strings.Contains(t, "country") || strings.Contains(t, "city")
	case KindCity:
		return strings.Contains(t, "city")
	default:
		return strings.Contains(t, "asn")
	}
}

// checkNetworks fails for a database without usable networks.
func checkNetworks(info Info) error {
	if info.Networks == 0 {
		return fmt.Errorf("%w: %s", ErrNoNetworks, info.Path)
	}
	return nil
}

// Data combines the configured databases; any of them MAY be missing (no data). It
// implements the lookups the policy needs and is never modified after construction.
type Data struct {
	country *CountryDB
	city    *CityDB
	asn     *ASNDB
}

// NewData combines the databases; nil means not configured.
func NewData(country *CountryDB, city *CityDB, asn *ASNDB) *Data {
	return &Data{country: country, city: city, asn: asn}
}

// canonical maps an IPv6 address that embeds an IPv4 address to that IPv4 address, so a
// client reaching an IPv6 service over 6to4 (2002::/16) or NAT64 (64:ff9b::/96) is
// located by its IPv4 data. MaxMind reserves these ranges for the embedded address
// (they are the "aliased" networks its reader resolves); the tables built here hold the
// IPv4 tree once, so the mapping happens on lookup instead of in the table. IPv4-mapped
// IPv6 (::ffff:0:0/96) is already unmapped by the request layer; Unmap here is defensive.
func canonical(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is4() {
		return ip
	}
	a := ip.As16()
	switch {
	case a[0] == 0x20 && a[1] == 0x02: // 2002::/16 (6to4): IPv4 in bytes 2–5
		return netip.AddrFrom4([4]byte{a[2], a[3], a[4], a[5]})
	case isNAT64(a): // 64:ff9b::/96: IPv4 in the last 4 bytes
		return netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]})
	default:
		return ip
	}
}

// isNAT64 reports whether a is in the well-known NAT64 prefix 64:ff9b::/96.
func isNAT64(a [16]byte) bool {
	prefix := [12]byte{0x00, 0x64, 0xff, 0x9b}
	return [12]byte(a[:12]) == prefix
}

// Country returns the packed country of ip from the Country database, else from the
// City database.
func (d *Data) Country(ip netip.Addr) (uint16, bool) {
	p := d.place(ip)
	return p.country, p.country != 0
}

// Continent returns the packed continent of ip from the Country database, else from the
// City database.
func (d *Data) Continent(ip netip.Addr) (uint8, bool) {
	p := d.place(ip)
	return p.continent, p.continent != 0
}

// place returns the country and continent of ip (zero when unknown).
func (d *Data) place(ip netip.Addr) place {
	ip = canonical(ip)
	if d.country != nil {
		return unpackPlace(d.country.table.lookup(ip))
	}
	if d.city != nil {
		if id := d.city.table.lookup(ip); id != 0 {
			loc := &d.city.locations[id-1]
			return place{country: loc.Country, continent: loc.Continent}
		}
	}
	return place{}
}

// HasCountry reports whether country lookups are possible.
func (d *Data) HasCountry() bool { return d.country != nil || d.city != nil }

// Location returns the location ID of ip (City database).
func (d *Data) Location(ip netip.Addr) (uint32, bool) {
	if d.city == nil {
		return 0, false
	}
	if id := d.city.table.lookup(canonical(ip)); id != 0 {
		return id - 1, true
	}
	return 0, false
}

// Locations returns all locations; a location ID indexes this slice. Do not modify it.
func (d *Data) Locations() []Location {
	if d.city == nil {
		return nil
	}
	return d.city.locations
}

// LocationCount returns the number of locations (IDs are 0 … LocationCount-1).
func (d *Data) LocationCount() int { return len(d.Locations()) }

// LocationInfo returns the packed country, region and lowercased city of a location.
func (d *Data) LocationInfo(id uint32) (country uint16, region, city string) {
	loc := d.city.locations[id]
	return loc.Country, loc.Region, loc.City
}

// ASN returns the AS number of ip (ASN database).
func (d *Data) ASN(ip netip.Addr) (uint32, bool) {
	if d.asn == nil {
		return 0, false
	}
	n := d.asn.table.lookup(canonical(ip))
	return n, n != 0
}

// ASNOrg returns the organisation name of an AS number ("" when unknown).
func (d *Data) ASNOrg(asn uint32) string {
	if d.asn == nil {
		return ""
	}
	if i, ok := slices.BinarySearchFunc(d.asn.orgs, asn, compareASN); ok {
		return d.asn.orgs[i].org
	}
	return ""
}

// ASNsOfOrg returns the AS numbers of an organisation (sorted), by its whole name
// compared case-insensitively; nil when the ASN database has no such name. It scans all
// organisations: it is called when a policy is compiled, never per request.
func (d *Data) ASNsOfOrg(name string) []uint32 {
	if d.asn == nil {
		return nil
	}
	var out []uint32
	for _, o := range d.asn.orgs {
		if strings.EqualFold(o.org, name) {
			out = append(out, o.asn)
		}
	}
	return out
}

// Infos returns the descriptions of the loaded databases.
func (d *Data) Infos() []Info {
	var out []Info
	if d.country != nil {
		out = append(out, d.country.info)
	}
	if d.city != nil {
		out = append(out, d.city.info)
	}
	if d.asn != nil {
		out = append(out, d.asn.info)
	}
	return out
}

// fileID identifies a file version for change detection.
type fileID struct {
	info os.FileInfo
}

// same reports whether the file at path is still the version recorded in f.
func (f fileID) same(path string) bool {
	now, err := os.Stat(path)
	return err == nil && os.SameFile(f.info, now) && now.Size() == f.info.Size() &&
		now.ModTime().Equal(f.info.ModTime())
}
