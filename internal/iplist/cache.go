package iplist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gaissmai/bart"
)

// Cache file permissions: lists may come from authenticated feeds.
const (
	cacheDirMode  = 0o700
	cacheFileMode = 0o600
)

var (
	errNoCache    = errors.New("no cached copy")
	errCacheWrite = errors.New("write cache")
)

// cacheMeta are the validators stored next to a cached list.
type cacheMeta struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	// Keyed marks copies written under a name that includes the headers; older copies
	// are named by the URL alone.
	Keyed bool `json:"keyed,omitempty"`
}

// headerHash identifies a set of request headers ("" for none; fmt prints map keys
// sorted). Only the hash is stored: headers hold credentials.
func headerHash(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", headers))
	return hex.EncodeToString(sum[:])
}

// cache keeps the last good copy of every URL source in dir/lists. With readOnly it
// reads copies but never writes (gatekeeper check).
type cache struct {
	dir      string
	readOnly bool
}

// paths returns the data and metadata file of url fetched with headers (their hash).
// Sources that send other headers may get other content, so each has its own copy.
func (c *cache) paths(url, headers string) (data, meta string) {
	key := url
	if headers != "" {
		key += "\n" + headers
	}
	sum := sha256.Sum256([]byte(key))
	base := filepath.Join(c.dir, "lists", hex.EncodeToString(sum[:]))
	return base + ".txt", base + ".json"
}

// load parses the cached copy of url and headers, else one from before the headers were
// part of the name. A copy without entries is refused like a response without entries:
// an emptied or truncated file must never become an empty list.
func (c *cache) load(url, headers string, maxSize int64) (*bart.Lite, cacheMeta, error) {
	table, meta, err := c.read(url, headers, maxSize)
	if headers == "" || !errors.Is(err, errNoCache) {
		return table, meta, err
	}
	table, meta, err = c.read(url, "", maxSize)
	if err == nil && meta.Keyed { // the copy of the source without headers
		return nil, cacheMeta{}, errNoCache
	}
	return table, meta, err
}

// read parses one cached copy.
func (c *cache) read(url, headers string, maxSize int64) (*bart.Lite, cacheMeta, error) {
	dataPath, metaPath := c.paths(url, headers)
	// #nosec G304 -- the path is a hash below the cache dir
	data, err := os.ReadFile(dataPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, cacheMeta{}, errNoCache
	}
	if err != nil {
		return nil, cacheMeta{}, fmt.Errorf("read cache: %w", err)
	}
	table, err := parseCached(data, maxSize)
	if err != nil {
		return nil, cacheMeta{}, err
	}
	return table, loadMeta(metaPath, url), nil
}

// dropOld removes the copy of url named without headers from before they were part of
// the name, so it is not used after they change.
func (c *cache) dropOld(url string) error {
	dataPath, metaPath := c.paths(url, "")
	if old := loadMeta(metaPath, url); old.URL != url || old.Keyed {
		return nil
	}
	return errors.Join(os.Remove(dataPath), os.Remove(metaPath))
}

// loadMeta reads the metadata of the copy of url; unusable or missing metadata is empty,
// which only costs a full download.
func loadMeta(path, url string) cacheMeta {
	var meta cacheMeta
	raw, err := os.ReadFile(path) // #nosec G304 -- a hash below the cache dir
	if err != nil || json.Unmarshal(raw, &meta) != nil || meta.URL != url {
		return cacheMeta{}
	}
	return meta
}

// parseCached parses a cached copy; one without entries is refused.
func parseCached(data []byte, maxSize int64) (*bart.Lite, error) {
	table, err := Parse(bytes.NewReader(data), maxSize)
	if err != nil {
		return nil, fmt.Errorf("parse cache: %w", err)
	}
	if table.Size() == 0 {
		return nil, fmt.Errorf("parse cache: %w", ErrEmptyList)
	}
	table = table.AggregatePersist()
	return table, nil
}

// store writes the copy of url and its validators atomically.
func (c *cache) store(url, headers string, data []byte, meta cacheMeta) error {
	if c.readOnly {
		return nil
	}
	dataPath, metaPath := c.paths(url, headers)
	if err := os.MkdirAll(filepath.Dir(dataPath), cacheDirMode); err != nil {
		return err
	}
	meta.URL, meta.Keyed = url, true
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := writeAtomic(dataPath, data); err != nil {
		return err
	}
	if err := writeAtomic(metaPath, raw); err != nil || headers == "" {
		return err
	}
	return c.dropOld(url)
}

// writeAtomic writes data to a temporary file next to path, syncs it and renames it.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(cacheFileMode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
