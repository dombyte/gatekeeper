package iplist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/util"
)

// ErrMissingDependency is wrapped by constructor errors for a nil or invalid dependency.
var ErrMissingDependency = errors.New("iplist: missing dependency")

// ErrStatus is returned for an HTTP response that is neither 200 nor 304.
var ErrStatus = errors.New("iplist: unexpected HTTP status")

// userAgent identifies the fetches; it names no person or installation.
const userAgent = "gatekeeper (ip list fetcher)"

// Doer sends HTTP requests (*http.Client).
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// URLSettings describe one URL source.
type URLSettings struct {
	// URL is the https URL of the list.
	URL string
	// MaxSize bounds the (decompressed) body.
	MaxSize int64
	// Timeout bounds one fetch.
	Timeout time.Duration
	// Headers are sent with every request (e.g. an Authorization header).
	Headers map[string]string
}

// URLSource fetches one list over HTTP with conditional requests. It is not safe for
// concurrent use; its owner (the registry) serialises the calls.
type URLSource struct {
	s       URLSettings
	client  Doer
	cache   *cache
	table   *bart.Lite
	etag    string
	lastMod string
}

// newURLSource returns a source for s using client; cache MAY be nil (no disk copy).
func newURLSource(s URLSettings, client Doer, c *cache) (*URLSource, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "Client", OK: client != nil},
		util.Requirement{Name: "URL", OK: s.URL != ""},
		util.Requirement{Name: "MaxSize", OK: s.MaxSize > 0},
		util.Requirement{Name: "Timeout", OK: s.Timeout > 0},
	); err != nil {
		return nil, err
	}
	return &URLSource{s: s, client: client, cache: c}, nil
}

// loadCache reads the last good copy from disk, if there is one, and keeps its
// validators for the next conditional request.
func (u *URLSource) loadCache() error {
	if u.cache == nil {
		return errNoCache
	}
	table, meta, err := u.cache.load(u.s.URL, headerHash(u.s.Headers), u.s.MaxSize)
	if err != nil {
		return err
	}
	u.table = table
	if meta.Keyed { // an old copy is fetched in full once, to be stored under its new name
		u.etag, u.lastMod = meta.ETag, meta.LastModified
	}
	return nil
}

// fetch requests the list. changed is false for 304 Not Modified and for a body with the
// same entries (a server without validators). On success the new
// table is kept and written to the cache; on error the previous table stays.
func (u *URLSource) fetch(ctx context.Context) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, u.s.Timeout)
	defer cancel()
	req, err := u.request(ctx)
	if err != nil {
		return false, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("fetch: %w", redactErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified && u.table != nil:
		return false, nil
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("%w: %s", ErrStatus, resp.Status)
	}
	return u.accept(resp)
}

// request builds the GET request with the source's headers and validators.
func (u *URLSource) request(ctx context.Context) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.s.URL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("request: %w", redactErr(err))
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range u.s.Headers {
		req.Header.Set(k, v)
	}
	if u.table != nil {
		if u.etag != "" {
			req.Header.Set("If-None-Match", u.etag)
		}
		if u.lastMod != "" {
			req.Header.Set("If-Modified-Since", u.lastMod)
		}
	}
	return req, nil
}

// accept reads and parses a 200 response, keeps it and writes the cache. changed
// reports entries that differ from the ones kept before.
func (u *URLSource) accept(resp *http.Response) (changed bool, err error) {
	body, err := readLimited(resp.Body, u.s.MaxSize)
	if err != nil {
		return false, err
	}
	table, err := Parse(bytes.NewReader(body), u.s.MaxSize)
	if err != nil {
		return false, err
	}
	if table.Size() == 0 {
		return false, ErrEmptyList
	}
	table = table.AggregatePersist()
	if changed = u.table == nil || !u.table.Equal(table); changed {
		u.table = table
	}
	u.etag, u.lastMod = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	return changed, u.store(body)
}

// store writes body and the validators to the cache, when there is one.
func (u *URLSource) store(body []byte) error {
	if u.cache == nil {
		return nil
	}
	meta := cacheMeta{ETag: u.etag, LastModified: u.lastMod}
	if err := u.cache.store(u.s.URL, headerHash(u.s.Headers), body, meta); err != nil {
		return fmt.Errorf("%w: %w", errCacheWrite, err)
	}
	return nil
}

// readLimited reads r completely, failing with ErrTooLarge beyond maxSize bytes.
func readLimited(r io.Reader, maxSize int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", redactErr(err))
	}
	if int64(len(body)) > maxSize {
		return nil, ErrTooLarge
	}
	return body, nil
}

// Redact returns u without user info, query and fragment, and with path segments that
// look like a key replaced, for logs and metric labels.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid URL"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	segments := strings.Split(u.Path, "/")
	for i, s := range segments {
		if looksSecret(s) {
			segments[i] = "REDACTED"
		}
	}
	u.Path, u.RawPath = strings.Join(segments, "/"), ""
	return u.String()
}

// minSecretLen is the shortest path segment taken for a key.
const minSecretLen = 20

// looksSecret reports a long path segment of letters and digits that is no file name.
// shortcut: a guess; keys that are short, all letters or hold a '.' stay visible, so put
// credentials into headers.
func looksSecret(s string) bool {
	return len(s) >= minSecretLen && !strings.Contains(s, ".") &&
		strings.ContainsAny(s, "0123456789") && strings.IndexFunc(s, unicode.IsLetter) >= 0
}

// redactErr removes the URL (which may hold credentials) from a *url.Error.
func redactErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %w", ue.Op, Redact(ue.URL), ue.Err)
	}
	return err
}
