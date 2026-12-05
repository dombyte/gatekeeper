package geoip

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/geoip/geoiptest"
	"github.com/dombyte/gatekeeper/internal/util"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func country(t *testing.T, d *Data, addr string) string {
	t.Helper()
	c, ok := d.Country(ip(addr))
	if !ok {
		return ""
	}
	return util.UnpackCountry(c)
}

func continent(t *testing.T, d *Data, addr string) string {
	t.Helper()
	c, ok := d.Continent(ip(addr))
	if !ok {
		return ""
	}
	return util.UnpackContinent(c)
}

func TestLoadCountry(t *testing.T) {
	t.Parallel()
	path := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE", Continent: "EU"},
		{CIDR: "198.51.100.0/24", Country: "AT"},
		{CIDR: "2001:db8::/32", Country: "CH", Continent: "EU"},
		{CIDR: "203.0.113.0/24"},                 // no data
		{CIDR: "100.64.0.0/24", Continent: "AS"}, // continent only (anycast)
	})
	db, err := LoadCountry(path)
	require.NoError(t, err)
	assert.Equal(t, 4, db.info.Networks)
	assert.Equal(t, "GeoLite2-Country", db.info.DatabaseType)
	assert.WithinDuration(t, time.Now(), db.info.BuildTime, time.Hour)
	d := NewData(db, nil, nil)
	assert.True(t, d.HasCountry())
	assert.Equal(t, "DE", country(t, d, "192.0.2.9"))
	assert.Equal(t, "AT", country(t, d, "198.51.100.1"))
	assert.Equal(t, "CH", country(t, d, "2001:db8::5"))
	assert.Empty(t, country(t, d, "203.0.113.1"))
	assert.Empty(t, country(t, d, "10.0.0.1"))
	assert.Empty(t, country(t, d, "100.64.0.1"), "a continent alone is no country")
	assert.Equal(t, "EU", continent(t, d, "192.0.2.9"))
	assert.Equal(t, "EU", continent(t, d, "2001:db8::5"))
	assert.Equal(t, "AS", continent(t, d, "100.64.0.1"))
	assert.Empty(t, continent(t, d, "198.51.100.1"), "a country alone is no continent")
	assert.Empty(t, continent(t, d, "10.0.0.1"))
	_, ok := d.Location(ip("192.0.2.9"))
	assert.False(t, ok)
	_, ok = d.ASN(ip("192.0.2.9"))
	assert.False(t, ok)
	assert.Nil(t, d.Locations())
	assert.Zero(t, d.LocationCount())
}

func TestLoadCity(t *testing.T) {
	t.Parallel()
	path := geoiptest.Write(t, "GeoLite2-City", []geoiptest.Network{
		{CIDR: "192.0.2.0/25", Continent: "EU", Country: "DE", Region: "BY", City: "Munich"},
		{CIDR: "192.0.2.128/25", Continent: "EU", Country: "DE", Region: "BY", City: "Munich"},
		{CIDR: "198.51.100.0/24", Country: "DE", Region: "HE", City: "Frankfurt am Main"},
		{CIDR: "203.0.113.0/24", Country: "FR"},
		// The same record as the first network: decoded once.
		{CIDR: "100.64.0.0/24", Continent: "EU", Country: "DE", Region: "BY", City: "Munich"},
		// Another record with the same location: one location.
		{CIDR: "100.65.0.0/24", Record: mmdbtype.Map{
			"continent":    mmdbtype.Map{"code": mmdbtype.String("EU")},
			"country":      mmdbtype.Map{"iso_code": mmdbtype.String("DE")},
			"subdivisions": mmdbtype.Slice{mmdbtype.Map{"iso_code": mmdbtype.String("BY")}},
			"city":         mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String("Munich")}},
			"postal":       mmdbtype.Map{"code": mmdbtype.String("80331")},
		}},
	})
	db, err := LoadCity(path)
	require.NoError(t, err)
	d := NewData(nil, db, nil)
	assert.Len(t, d.Locations(), 3, "identical locations share one entry")
	id, ok := d.Location(ip("192.0.2.200"))
	require.True(t, ok)
	for _, addr := range []string{"100.64.0.1", "100.65.0.1"} {
		other, ok := d.Location(ip(addr))
		require.True(t, ok, addr)
		assert.Equal(t, id, other, addr)
	}
	id0, ok := d.Location(ip("10.0.0.1"))
	assert.False(t, ok)
	assert.Zero(t, id0)
	eu, _ := util.PackContinent("EU")
	assert.Equal(t, Location{Country: pack("DE"), Continent: eu, Region: "DE-BY", City: "munich"},
		d.Locations()[id])
	assert.Equal(t, "EU", continent(t, d, "192.0.2.1"), "continent from the city database")
	assert.Empty(t, continent(t, d, "203.0.113.1"))
	assert.Equal(t, "DE", country(t, d, "198.51.100.1"), "country from the city database")
	assert.Equal(t, "FR", country(t, d, "203.0.113.1"))
	assert.Equal(t, KindCity, d.Infos()[0].Kind)
	assert.Equal(t, 3, d.LocationCount())
	c, region, city := d.LocationInfo(id)
	assert.Equal(t, pack("DE"), c)
	assert.Equal(t, "DE-BY", region)
	assert.Equal(t, "munich", city)
}

func TestLoadASN(t *testing.T) {
	t.Parallel()
	path := geoiptest.Write(t, "GeoLite2-ASN", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", ASN: 64496, ASNOrg: "Example Hosting GmbH"},
		{CIDR: "198.51.100.0/24", ASN: 64511, ASNOrg: "Example Hosting GmbH"},
		{CIDR: "203.0.113.0/24", ASN: 64500},
	})
	db, err := LoadASN(path)
	require.NoError(t, err)
	d := NewData(nil, nil, db)
	n, ok := d.ASN(ip("192.0.2.1"))
	require.True(t, ok)
	assert.Equal(t, uint32(64496), n)
	assert.Equal(t, "Example Hosting GmbH", d.ASNOrg(64496))
	assert.Empty(t, d.ASNOrg(64500), "an AS without organisation")
	assert.Equal(t, []uint32{64496, 64511}, d.ASNsOfOrg("example hosting GMBH"))
	assert.Nil(t, d.ASNsOfOrg("Example Hosting"), "names are compared whole")
	assert.Nil(t, NewData(nil, nil, nil).ASNsOfOrg("Example Hosting GmbH"))
	assert.Empty(t, NewData(nil, nil, nil).ASNOrg(64496))
	assert.False(t, d.HasCountry())
	_, ok = d.Country(ip("192.0.2.1"))
	assert.False(t, ok)
}

// TestAliasedNetworks checks that a client reaching an IPv6 service over 6to4 or NAT64
// is located by the embedded IPv4 address, not treated as having no data.
func TestAliasedNetworks(t *testing.T) {
	t.Parallel()
	cpath := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "198.51.100.0/24", Country: "RU"},
	})
	apath := geoiptest.Write(t, "GeoLite2-ASN", []geoiptest.Network{
		{CIDR: "198.51.100.0/24", ASN: 64500},
	})
	cdb, err := LoadCountry(cpath)
	require.NoError(t, err)
	adb, err := LoadASN(apath)
	require.NoError(t, err)
	d := NewData(cdb, nil, adb)
	// 198.51.100.9 embedded in 6to4 (2002::/16) and NAT64 (64:ff9b::/96).
	for _, addr := range []string{"198.51.100.9", "2002:c633:6409::1", "64:ff9b::c633:6409"} {
		assert.Equal(t, "RU", country(t, d, addr), addr)
		n, ok := d.ASN(ip(addr))
		require.True(t, ok, addr)
		assert.Equal(t, uint32(64500), n, addr)
	}
	// A genuine IPv6 address outside those ranges is unaffected.
	assert.Empty(t, country(t, d, "2001:db8::1"))
}

func TestLoad_Errors(t *testing.T) {
	t.Parallel()
	asn := geoiptest.Write(t, "GeoLite2-ASN", []geoiptest.Network{{CIDR: "192.0.2.0/24", ASN: 1}})
	_, err := LoadCountry(asn)
	require.ErrorIs(t, err, ErrWrongType)
	_, err = LoadCity(asn)
	require.ErrorIs(t, err, ErrWrongType)
	empty := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{{CIDR: "192.0.2.0/24"}})
	_, err = LoadCountry(empty)
	require.ErrorIs(t, err, ErrNoNetworks)
	_, err = LoadASN(empty)
	require.ErrorIs(t, err, ErrWrongType)
	_, err = LoadCountry("/nonexistent.mmdb")
	require.Error(t, err)
}

// TestLoad_Broken checks that a corrupt file or a record of the wrong shape fails the
// load instead of leaving networks out.
func TestLoad_Broken(t *testing.T) {
	t.Parallel()
	corrupt := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE"},
	})
	data, err := os.ReadFile(corrupt)
	require.NoError(t, err)
	copy(data, bytes.Repeat([]byte{0xff}, 64)) // the search tree is at the start
	require.NoError(t, os.WriteFile(corrupt, data, 0o600))
	_, err = LoadCountry(corrupt)
	require.ErrorContains(t, err, "search tree is corrupt")

	broken := func(dbType string, rec mmdbtype.Map) string {
		return geoiptest.Write(t, dbType, []geoiptest.Network{{CIDR: "192.0.2.0/24", Record: rec}})
	}
	country := mmdbtype.Map{"country": mmdbtype.String("DE")} // a string, not a map
	_, err = LoadCountry(broken("GeoLite2-Country", country))
	require.ErrorContains(t, err, "geoip: decode")
	_, err = LoadCity(broken("GeoLite2-City", country))
	require.ErrorContains(t, err, "geoip: decode")
	asn := mmdbtype.Map{"autonomous_system_number": mmdbtype.String("64496")}
	_, err = LoadASN(broken("GeoLite2-ASN", asn))
	require.ErrorContains(t, err, "geoip: decode")
}

func TestLoader(t *testing.T) {
	t.Parallel()
	path := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE"},
	})
	var l Loader
	d1, changed, err := l.Load(Paths{Country: path})
	require.NoError(t, err)
	assert.True(t, changed)
	d2, changed, err := l.Load(Paths{Country: path})
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Same(t, d1.country, d2.country, "an unchanged file is not loaded again")

	// A replaced file is loaded again.
	next := geoiptest.Write(t, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "AT"},
	})
	data, err := os.ReadFile(next)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)))
	d3, changed, err := l.Load(Paths{Country: path})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, "AT", country(t, d3, "192.0.2.1"))

	// A broken file fails and keeps the previous database.
	require.NoError(t, os.WriteFile(path, []byte("broken"), 0o600))
	_, _, err = l.Load(Paths{Country: path})
	require.Error(t, err)
	assert.Same(t, d3.country, l.country.db)

	// A database that fails keeps all previous ones.
	asn := geoiptest.Write(t, "GeoLite2-ASN", []geoiptest.Network{{CIDR: "192.0.2.0/24", ASN: 1}})
	city := geoiptest.Write(t, "GeoLite2-City", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE"},
	})
	for _, p := range []Paths{
		{Country: "/nonexistent.mmdb"}, {City: asn}, {City: city, ASN: city},
	} {
		_, _, err = l.Load(p)
		require.Error(t, err, p)
		assert.Same(t, d3.country, l.country.db)
	}
	all, changed, err := l.Load(Paths{Country: next, City: city, ASN: asn})
	require.NoError(t, err)
	assert.True(t, changed)
	var kinds []string
	for _, info := range all.Infos() {
		kinds = append(kinds, info.Kind)
	}
	assert.Equal(t, []string{KindCountry, KindCity, KindASN}, kinds)

	// Removing the database is a change.
	d4, changed, err := l.Load(Paths{})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.False(t, d4.HasCountry())
	assert.Empty(t, d4.Infos())
}

func pack(code string) uint16 {
	c, _ := util.PackCountry(code)
	return c
}

func BenchmarkCountry(b *testing.B) {
	path := geoiptest.Write(b, "GeoLite2-Country", []geoiptest.Network{
		{CIDR: "192.0.2.0/24", Country: "DE"},
	})
	db, err := LoadCountry(path)
	if err != nil {
		b.Fatal(err)
	}
	d := NewData(db, nil, nil)
	addr := ip("192.0.2.7")
	b.ReportAllocs()
	for b.Loop() {
		d.Country(addr)
	}
}
