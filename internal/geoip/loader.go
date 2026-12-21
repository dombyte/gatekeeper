package geoip

import (
	"os"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Paths are the configured database files; "" means not configured.
type Paths struct {
	Country string
	City    string
	ASN     string
}

// Loader loads the databases and keeps them between loads: a database is built again
// only when its path or file changed. It is used by one goroutine (the reloader).
type Loader struct {
	country loaded[*CountryDB]
	city    loaded[*CityDB]
	asn     loaded[*ASNDB]
}

// loaded is the last build of one database.
type loaded[T any] struct {
	path string
	info os.FileInfo
	db   T
}

// Load returns the databases of p. On error nothing is kept, so the previous databases
// stay current.
func (l *Loader) Load(p Paths) (*Data, error) {
	country, err := get(&l.country, p.Country, LoadCountry)
	if err != nil {
		return nil, err
	}
	city, err := get(&l.city, p.City, LoadCity)
	if err != nil {
		return nil, err
	}
	asn, err := get(&l.asn, p.ASN, LoadASN)
	if err != nil {
		return nil, err
	}
	l.country, l.city, l.asn = country, city, asn
	return NewData(country.db, city.db, asn.db), nil
}

// get returns the database at path, built again only when path or the file changed.
func get[T any](prev *loaded[T], path string, load func(string) (T, error),
) (loaded[T], error) {
	if path == "" {
		return loaded[T]{}, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return loaded[T]{}, err
	}
	if prev.path == path && util.SameVersion(prev.info, info) {
		return *prev, nil
	}
	db, err := load(path)
	if err != nil {
		return loaded[T]{}, err
	}
	return loaded[T]{path: path, info: info, db: db}, nil
}
