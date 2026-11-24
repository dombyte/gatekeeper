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
}

// cache keeps the last good copy of every URL source in dir/lists. With readOnly it
// reads copies but never writes (gatekeeper check).
type cache struct {
	dir      string
	readOnly bool
}

// paths returns the data and metadata file of url.
func (c *cache) paths(url string) (data, meta string) {
	sum := sha256.Sum256([]byte(url))
	base := filepath.Join(c.dir, "lists", hex.EncodeToString(sum[:]))
	return base + ".txt", base + ".json"
}

// load parses the cached copy of url. A copy without entries is refused like a response
// without entries: an emptied or truncated file must never become an empty list.
func (c *cache) load(url string, maxSize int64) (*bart.Lite, cacheMeta, error) {
	dataPath, metaPath := c.paths(url)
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
	var meta cacheMeta
	if raw, err := os.ReadFile(metaPath); err == nil { // #nosec G304 -- see above
		if json.Unmarshal(raw, &meta) != nil || meta.URL != url {
			meta = cacheMeta{} // unusable validators only cost a full download
		}
	}
	return table, meta, nil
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
	return table, nil
}

// store writes the copy of url and its validators atomically.
func (c *cache) store(url string, data []byte, meta cacheMeta) error {
	if c.readOnly {
		return nil
	}
	dataPath, metaPath := c.paths(url)
	if err := os.MkdirAll(filepath.Dir(dataPath), cacheDirMode); err != nil {
		return err
	}
	meta.URL = url
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := writeAtomic(dataPath, data); err != nil {
		return err
	}
	return writeAtomic(metaPath, raw)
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
