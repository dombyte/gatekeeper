// Package geoiptest writes small MaxMind DB files for tests, so no test needs a real
// GeoLite2 file.
package geoiptest

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// recordSize is the smallest MaxMind DB record size, enough for test databases.
const recordSize = 24

// Network is one network of a test database.
type Network struct {
	// CIDR is the network.
	CIDR string
	// Continent is the continent code (Country and City databases).
	Continent string
	// Country is the ISO country code (Country and City databases).
	Country string
	// Region is the subdivision code without the country (City databases).
	Region string
	// City is the English city name (City databases).
	City string
	// ASN is the AS number (ASN databases).
	ASN uint32
	// ASNOrg is the organisation of the AS (ASN databases).
	ASNOrg string
	// Record, when set, is written instead of the fields above (e.g. a broken record).
	Record mmdbtype.Map
}

// Write creates a database of the given type (e.g. "GeoLite2-City") with networks in
// t's temp dir and returns its path.
func Write(t testing.TB, dbType string, networks []Network) string {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: dbType, RecordSize: recordSize, IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range networks {
		_, ipnet, err := net.ParseCIDR(n.CIDR)
		if err != nil {
			t.Fatal(err)
		}
		if err := tree.Insert(ipnet, n.data()); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), dbType+".mmdb")
	f, err := os.Create(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	return path
}

// data returns Record, else the record of the fields.
func (n Network) data() mmdbtype.Map {
	if n.Record != nil {
		return n.Record
	}
	return record(n)
}

// record builds the data of one network in the GeoLite2 layout.
func record(n Network) mmdbtype.Map {
	m := mmdbtype.Map{}
	if n.Continent != "" {
		m["continent"] = mmdbtype.Map{"code": mmdbtype.String(n.Continent)}
	}
	if n.Country != "" {
		m["country"] = mmdbtype.Map{"iso_code": mmdbtype.String(n.Country)}
	}
	if n.Region != "" {
		m["subdivisions"] = mmdbtype.Slice{mmdbtype.Map{"iso_code": mmdbtype.String(n.Region)}}
	}
	if n.City != "" {
		m["city"] = mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(n.City)}}
	}
	if n.ASN != 0 {
		m["autonomous_system_number"] = mmdbtype.Uint32(n.ASN)
	}
	if n.ASNOrg != "" {
		m["autonomous_system_organization"] = mmdbtype.String(n.ASNOrg)
	}
	return m
}
