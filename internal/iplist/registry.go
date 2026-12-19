package iplist

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Source kinds in SourceStatus.
const (
	KindFile = "file"
	KindURL  = "url"
)

// ListSpec describes one list to build.
type ListSpec struct {
	// Name is the list name.
	Name string
	// Sources are merged into the list.
	Sources []SourceSpec
}

// SourceSpec is one source of a list: exactly one of File and URL is set.
type SourceSpec struct {
	File    string
	URL     string
	MaxSize int64
	Refresh time.Duration
	Timeout time.Duration
	Headers map[string]string
}

// List is a built list: the merged table and the status of its sources.
type List struct {
	// Name is the list name.
	Name string
	// Table holds the entries of all sources; never modified after Build.
	Table *bart.Lite
	// Sources are the statuses of the list's sources, in configuration order.
	Sources []SourceStatus
}

// SourceStatus is the state of one source.
type SourceStatus struct {
	// Kind is KindFile or KindURL.
	Kind string `json:"kind"`
	// Location is the file path or the redacted URL.
	Location string `json:"location"`
	// Up reports whether the last load or fetch succeeded.
	Up bool `json:"up"`
	// Entries is the number of prefixes of the source's current data.
	Entries int `json:"entries"`
	// LastSuccess is the time of the last successful load or fetch.
	LastSuccess time.Time `json:"last_success"`
	// LastError is the error of the last failed load or fetch, if any.
	LastError string `json:"last_error,omitempty"`
	// Errors counts failed loads and fetches since the start.
	Errors uint64 `json:"errors"`
}

// Settings configure the registry.
type Settings struct {
	// CacheDir holds the last good copy of URL sources.
	CacheDir string
	// ReadOnlyCache reads cached copies but never writes them (gatekeeper check).
	ReadOnlyCache bool
	// NoRefresh fetches URL sources once and starts no refreshers (CLI commands).
	NoRefresh bool
}

// Deps are the registry's dependencies.
type Deps struct {
	Client Doer
	Clock  util.Clock
	Log    zerolog.Logger
}

// Registry builds lists and keeps the state of their sources between builds: unchanged
// files are not parsed again, URL sources are fetched once and then refreshed by their
// own goroutine. Build, Statuses and RefreshAll are called by one goroutine only (the
// reloader); the refreshers publish their results under each source's lock.
type Registry struct {
	s       Settings
	d       Deps
	cache   *cache
	files   map[string]*fileState
	urls    map[string]*urlState
	merged  map[string]mergedList
	last    usage // what the last successful Build used, dropped from the rest by Commit
	updates chan struct{}
	changed atomic.Bool
	ctx     context.Context //nolint:containedctx // lifetime of the refreshers, ended by Close
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// usage is what one Build used: file paths, URL source keys and list names.
type usage struct {
	files, urls, lists map[string]bool
}

// mergedList remembers the merge of a list's source tables.
type mergedList struct {
	inputs []*bart.Lite
	table  *bart.Lite
}

// NewRegistry returns an empty registry. Close stops its refreshers.
func NewRegistry(s Settings, d Deps) (*Registry, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "Client", OK: d.Client != nil},
		util.Requirement{Name: "Clock", OK: d.Clock != nil},
	); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Registry{
		s: s, d: d, files: map[string]*fileState{}, urls: map[string]*urlState{},
		merged: map[string]mergedList{}, updates: make(chan struct{}, 1),
		ctx: ctx, cancel: cancel,
	}
	if s.CacheDir != "" {
		r.cache = &cache{dir: s.CacheDir, readOnly: s.ReadOnlyCache}
	}
	return r, nil
}

// Updates receives a value after a refresher fetched new data or failed; call
// DataChanged to tell the two apart. Values are coalesced.
func (r *Registry) Updates() <-chan struct{} { return r.updates }

// DataChanged reports, and resets, whether a refresher fetched new data since the last
// call.
func (r *Registry) DataChanged() bool { return r.changed.Swap(false) }

// Close stops the refreshers and waits for them.
func (r *Registry) Close() {
	r.cancel()
	r.wg.Wait()
}

// Build returns the lists of specs. Sources whose data did not change are reused; new
// URL sources are fetched now (their cached copy is the fallback). Any source without
// usable data fails the whole build, so a list is never applied incomplete. Sources the
// build does not use keep running until Commit: the reload may still fail, and then the
// running lists still need them.
func (r *Registry) Build(ctx context.Context, specs []ListSpec) (map[string]*List, error) {
	used := usage{files: map[string]bool{}, urls: map[string]bool{}, lists: map[string]bool{}}
	lists := make(map[string]*List, len(specs))
	for _, spec := range specs {
		l, err := r.buildList(ctx, spec, used.files, used.urls)
		if err != nil {
			return nil, fmt.Errorf("iplist: list %q: %w", spec.Name, err)
		}
		lists[spec.Name] = l
		used.lists[spec.Name] = true
	}
	r.last = used
	return lists, nil
}

// Commit drops the sources and merges the last successful Build did not use, and stops
// their refreshers. Call it once the lists of that Build are applied.
func (r *Registry) Commit() {
	if r.last.files == nil {
		return
	}
	r.prune(r.last)
}

// buildList loads the sources of one list and merges them.
func (r *Registry) buildList(ctx context.Context, spec ListSpec,
	usedFiles, usedURLs map[string]bool,
) (*List, error) {
	l := &List{Name: spec.Name}
	tables := make([]*bart.Lite, 0, len(spec.Sources))
	for _, src := range spec.Sources {
		table, status, err := r.source(ctx, src, usedFiles, usedURLs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", status.Location, err)
		}
		tables = append(tables, table)
		l.Sources = append(l.Sources, status)
	}
	l.Table = r.merge(spec.Name, tables)
	return l, nil
}

// source returns the current table and status of one source.
func (r *Registry) source(ctx context.Context, src SourceSpec,
	usedFiles, usedURLs map[string]bool,
) (*bart.Lite, SourceStatus, error) {
	if src.File != "" {
		usedFiles[src.File] = true
		return r.fileSource(src)
	}
	key := urlKey(src)
	usedURLs[key] = true
	st, ok := r.urls[key]
	if !ok {
		var err error
		if st, err = r.startURL(ctx, key, src); err != nil {
			return nil, SourceStatus{Kind: KindURL, Location: Redact(src.URL)}, err
		}
	}
	return st.current()
}

// merge returns the union of tables, reusing the previous merge when its inputs are the
// same tables. A single table is used as is.
func (r *Registry) merge(name string, tables []*bart.Lite) *bart.Lite {
	if len(tables) == 1 {
		return tables[0]
	}
	if m, ok := r.merged[name]; ok && slices.Equal(m.inputs, tables) {
		return m.table
	}
	out := new(bart.Lite)
	for _, t := range tables {
		out.Union(t)
	}
	out = out.AggregatePersist()
	r.merged[name] = mergedList{inputs: tables, table: out}
	return out
}

// prune drops the state of sources and merges not in used.
func (r *Registry) prune(used usage) {
	for path := range r.files {
		if !used.files[path] {
			delete(r.files, path)
		}
	}
	for key, st := range r.urls {
		if !used.urls[key] {
			st.stop()
			delete(r.urls, key)
		}
	}
	for name := range r.merged {
		if !used.lists[name] {
			delete(r.merged, name)
		}
	}
}

// Statuses returns the current status of every source of lists, in their order.
func (r *Registry) Statuses(specs []ListSpec) map[string][]SourceStatus {
	out := make(map[string][]SourceStatus, len(specs))
	for _, spec := range specs {
		for _, src := range spec.Sources {
			out[spec.Name] = append(out[spec.Name], r.status(src))
		}
	}
	return out
}

// status returns the status of one source, or an empty one if it is unknown.
func (r *Registry) status(src SourceSpec) SourceStatus {
	if src.File != "" {
		if st, ok := r.files[src.File]; ok {
			return st.status
		}
		return SourceStatus{Kind: KindFile, Location: src.File}
	}
	if st, ok := r.urls[urlKey(src)]; ok {
		_, status, _ := st.current() //nolint:errcheck // only the status is wanted
		return status
	}
	return SourceStatus{Kind: KindURL, Location: Redact(src.URL)}
}

// RefreshAll asks every refresher to fetch now; new data arrives through Updates.
func (r *Registry) RefreshAll() {
	for _, st := range r.urls {
		select {
		case st.kick <- struct{}{}:
		default: // a fetch is already pending
		}
	}
}

// notify signals the reloader that a refresher has a result.
func (r *Registry) notify(dataChanged bool) {
	if dataChanged {
		r.changed.Store(true)
	}
	select {
	case r.updates <- struct{}{}:
	default:
	}
}

// fileState is the last load of a file source.
type fileState struct {
	info   os.FileInfo
	table  *bart.Lite
	status SourceStatus
}

// fileSource returns the table of a file source, parsing the file again only when its
// identity, size or modification time changed.
func (r *Registry) fileSource(src SourceSpec) (*bart.Lite, SourceStatus, error) {
	st, ok := r.files[src.File]
	if !ok {
		st = &fileState{status: SourceStatus{Kind: KindFile, Location: src.File}}
		r.files[src.File] = st
	}
	info, err := os.Stat(src.File)
	if err == nil && st.table != nil && sameFile(st.info, info) {
		return st.table, st.status, nil
	}
	var table *bart.Lite
	if err == nil {
		table, err = loadFile(src.File, info, src.MaxSize)
	}
	if err != nil {
		st.status.Up, st.status.LastError = false, err.Error()
		st.status.Errors++
		return nil, st.status, err
	}
	return r.applyFile(st, src.File, info, table)
}

// applyFile stores a freshly loaded file table, or keeps the last good one when the file
// had entries and now has none (an in-place rewrite or an incident caught mid-write):
// emptying the list would open a blocklist, so it fails closed and warns. The entries
// return once the file has data again, or at the next restart; an intentionally emptied
// list follows the same path, so replace a list file by renaming a new file over it.
func (r *Registry) applyFile(st *fileState, path string, info os.FileInfo, table *bart.Lite,
) (*bart.Lite, SourceStatus, error) {
	if table.Size() == 0 && st.table != nil && st.table.Size() > 0 {
		r.d.Log.Warn().Str("source", path).
			Msg("list file is now empty, keeping the last good entries")
		st.info = info
		st.status.Up, st.status.LastError = false, errNowEmpty.Error()
		st.status.Errors++
		return st.table, st.status, nil
	}
	st.info, st.table = info, table
	st.status = SourceStatus{
		Kind: KindFile, Location: path, Up: true,
		Entries: table.Size(), LastSuccess: r.d.Clock.Now(), Errors: st.status.Errors,
	}
	return table, st.status, nil
}

// loadFile parses the list file at path.
func loadFile(path string, info os.FileInfo, maxSize int64) (*bart.Lite, error) {
	if info.Size() > maxSize {
		return nil, ErrTooLarge
	}
	f, err := os.Open(path) // #nosec G304 -- list files are chosen by the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	table, err := Parse(f, maxSize)
	if err != nil {
		return nil, err
	}
	table = table.AggregatePersist()
	return table, nil
}

// sameFile reports whether b is the same, unchanged file as a.
func sameFile(a, b os.FileInfo) bool {
	return a != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// ErrNoData is returned for a URL source that could not be fetched and has no usable
// cache: unlike the other errors of Build, it may pass by itself.
var ErrNoData = errors.New("no data: fetch failed and no cached copy")

// errNowEmpty is recorded when a file source that had entries now parses to none; the
// last good table is kept (see fileSource).
var errNowEmpty = errors.New("list file became empty, keeping the last good entries")
