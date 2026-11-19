// Package watch reports changes of the files gatekeeper loads. It watches their
// directories (so atomic saves and Kubernetes ConfigMap symlink swaps are seen), keeps
// only events that concern a watched file, and debounces them into one notification per
// burst. What changed is decided by the loaders; the watcher only says when to look.
package watch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Kind says what a watched file is; kinds of one burst are combined.
type Kind uint8

// Kinds of watched files.
const (
	KindConfig Kind = 1 << iota
	KindList
	KindGeoIP
)

// String returns the reload trigger name of the most important kind in k.
func (k Kind) String() string {
	switch {
	case k&KindConfig != 0:
		return "config"
	case k&KindList != 0:
		return "list"
	case k&KindGeoIP != 0:
		return "geoip"
	default:
		return "none"
	}
}

// Path is a watched file, or a directory whose *.yaml/*.yml files are watched.
type Path struct {
	Name string
	Kind Kind
	Dir  bool
}

// ErrMissingDependency is wrapped by constructor errors for a nil dependency.
var ErrMissingDependency = errors.New("watch: missing dependency")

// Deps are the watcher's dependencies.
type Deps struct {
	Clock util.Clock
	Log   zerolog.Logger
}

// Watcher watches files. Set may be called while Run runs.
type Watcher struct {
	d        Deps
	debounce time.Duration
	fs       *fsnotify.Watcher

	mu    sync.Mutex
	files map[string]Kind // file → kind
	dirs  map[string]Kind // source directory → kind of its YAML files
	// needed are the directories that hold watched paths. Their parents are watched too,
	// so a directory replaced as a whole (renamed or recreated) is watched again.
	needed map[string]bool
	added  map[string]bool // directories registered with fsnotify
}

// allKinds is reported when events were lost: everything is loaded again.
const allKinds = KindConfig | KindList | KindGeoIP

// New returns a watcher that reports a burst of changes debounce after its last event.
func New(d Deps, debounce time.Duration) (*Watcher, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "Clock", OK: d.Clock != nil},
		util.Requirement{Name: "debounce", OK: debounce > 0},
	); err != nil {
		return nil, err
	}
	fs, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("watch: %w", err)
	}
	return &Watcher{
		d: d, debounce: debounce, fs: fs, files: map[string]Kind{},
		dirs: map[string]Kind{}, needed: map[string]bool{}, added: map[string]bool{},
	}, nil
}

// Set replaces the watched paths. Directories that cannot be watched are logged and
// skipped; they are tried again on the next Set.
func (w *Watcher) Set(paths []Path) {
	files, dirs, needed := targets(paths)
	watched := withParents(needed)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.files, w.dirs, w.needed = files, dirs, needed
	for dir := range w.added {
		if !watched[dir] {
			w.remove(dir)
		}
	}
	for dir := range watched {
		w.add(dir)
	}
}

// targets splits paths into files and source directories with their kinds, and the
// directories that hold them. A file reached through a symbolic link is also watched at
// its target: a change there produces events only in the target's directory.
func targets(paths []Path) (files, dirs map[string]Kind, needed map[string]bool) {
	files, dirs, needed = map[string]Kind{}, map[string]Kind{}, map[string]bool{}
	for _, p := range paths {
		name := filepath.Clean(p.Name)
		if p.Dir {
			dirs[name] |= p.Kind
			needed[name] = true
			continue
		}
		for _, f := range withTarget(name) {
			files[f] |= p.Kind
			needed[filepath.Dir(f)] = true
		}
	}
	return files, dirs, needed
}

// withTarget returns name and, when it resolves to another path through symbolic links,
// that path.
func withTarget(name string) []string {
	target, err := filepath.EvalSymlinks(name)
	if err != nil || target == name {
		return []string{name}
	}
	return []string{name, target}
}

// withParents returns dirs and their parent directories.
func withParents(dirs map[string]bool) map[string]bool {
	out := make(map[string]bool, 2*len(dirs)) //nolint:mnd // each directory and its parent
	for dir := range dirs {
		out[dir] = true
		out[filepath.Dir(dir)] = true
	}
	return out
}

// add registers dir with fsnotify unless it already is; w.mu is held. A missing
// directory is no warning: it is added when it appears (its parent is watched).
func (w *Watcher) add(dir string) {
	if w.added[dir] {
		return
	}
	if err := w.fs.Add(dir); err != nil {
		ev := w.d.Log.Warn()
		if errors.Is(err, fs.ErrNotExist) {
			ev = w.d.Log.Debug()
		}
		ev.Str("dir", dir).Err(err).Msg("cannot watch directory")
		return
	}
	w.added[dir] = true
}

// remove unregisters dir; w.mu is held.
func (w *Watcher) remove(dir string) {
	_ = w.fs.Remove(dir) //nolint:errcheck // the watch is gone already when dir was removed
	delete(w.added, dir)
}

// burst collects the events of one burst until it is delivered.
type burst struct {
	pending Kind
	last    time.Time
	timer   <-chan time.Time
}

// Run sends the kinds of every burst of changes to out until ctx ends. out should have
// a buffer of one: a burst that cannot be delivered is merged with the next one, so no
// change is lost while the receiver is busy.
func (w *Watcher) Run(ctx context.Context, out chan<- Kind) error {
	defer func() { _ = w.fs.Close() }()
	var b burst
	for w.step(ctx, &b, out) {
	}
	return nil
}

// step handles one event, error or timer; false ends Run.
func (w *Watcher) step(ctx context.Context, b *burst, out chan<- Kind) bool {
	select {
	case <-ctx.Done():
		return false
	case ev, ok := <-w.fs.Events:
		if ok {
			w.event(b, ev)
		}
		return ok
	case err, ok := <-w.fs.Errors:
		if ok {
			w.failed(b, err)
		}
		return ok
	case <-b.timer:
		w.fire(b, out)
		return true
	}
}

// event adds a relevant event to the burst.
func (w *Watcher) event(b *burst, ev fsnotify.Event) {
	if k := w.relevant(ev); k != 0 {
		w.mark(b, k)
	}
}

// failed logs a watcher error. Lost events (a full kernel queue) may hide any change,
// so everything is loaded again.
func (w *Watcher) failed(b *burst, err error) {
	w.d.Log.Warn().Err(err).Msg("file watcher error")
	if errors.Is(err, fsnotify.ErrEventOverflow) {
		w.mark(b, allKinds)
	}
}

// mark adds k to the burst and starts its timer.
func (w *Watcher) mark(b *burst, k Kind) {
	b.pending |= k
	b.last = w.d.Clock.Now()
	if b.timer == nil {
		b.timer = w.d.Clock.After(w.debounce)
	}
}

// fire delivers the burst once no event came for the debounce time; a busy receiver
// gets it after another debounce.
func (w *Watcher) fire(b *burst, out chan<- Kind) {
	b.timer = nil
	if wait := w.debounce - w.d.Clock.Now().Sub(b.last); wait > 0 {
		b.timer = w.d.Clock.After(wait)
		return
	}
	select {
	case out <- b.pending:
		b.pending = 0
	default:
		b.timer = w.d.Clock.After(w.debounce)
	}
}

// relevant returns the kinds an event concerns: a watched file, a replaced directory
// with watched paths, a YAML file in a source directory, or a Kubernetes "..data" swap
// in a directory with watched files.
func (w *Watcher) relevant(ev fsnotify.Event) Kind {
	if ev.Op == fsnotify.Chmod {
		return 0
	}
	name := filepath.Clean(ev.Name)
	w.mu.Lock()
	defer w.mu.Unlock()
	if k, ok := w.files[name]; ok {
		return k
	}
	if w.needed[name] {
		return w.replaced(name, ev.Op)
	}
	return w.inDir(filepath.Dir(name), filepath.Base(name))
}

// replaced handles an event for a directory with watched paths: when it was created,
// removed or renamed, the directory at that path is watched again and its paths count
// as changed. w.mu is held.
func (w *Watcher) replaced(dir string, op fsnotify.Op) Kind {
	if !op.Has(fsnotify.Create | fsnotify.Remove | fsnotify.Rename) {
		return 0
	}
	w.remove(dir)
	w.add(dir)
	return w.kindsIn(dir)
}

// inDir returns the kinds an event for base in dir concerns; w.mu is held.
func (w *Watcher) inDir(dir, base string) Kind {
	k := Kind(0)
	if dk, ok := w.dirs[dir]; ok && isYAML(base) {
		k |= dk
	}
	if strings.HasPrefix(base, "..") {
		k |= w.kindsIn(dir)
	}
	return k
}

// kindsIn returns the kinds of all watched paths in dir.
func (w *Watcher) kindsIn(dir string) Kind {
	k := w.dirs[dir]
	for f, fk := range w.files {
		if filepath.Dir(f) == dir {
			k |= fk
		}
	}
	return k
}

// isYAML reports a visible *.yaml or *.yml file name.
func isYAML(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return !strings.HasPrefix(name, ".") && (ext == ".yaml" || ext == ".yml")
}
