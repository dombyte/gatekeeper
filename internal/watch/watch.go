// Package watch reports changes of the files gatekeeper loads. It watches their
// directories (so atomic saves and Kubernetes ConfigMap symlink swaps are seen), keeps
// only events that concern a watched file, and debounces them into one notification per
// burst. What changed is decided by the loaders; the watcher only says when to look.
package watch

import (
	"context"
	"errors"
	"fmt"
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
	added map[string]bool // directories registered with fsnotify
}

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
		dirs: map[string]Kind{}, added: map[string]bool{},
	}, nil
}

// Set replaces the watched paths. Directories that cannot be watched are logged and
// skipped; they are tried again on the next Set.
func (w *Watcher) Set(paths []Path) {
	files, dirs, need := targets(paths)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.files, w.dirs = files, dirs
	for dir := range w.added {
		if !need[dir] {
			_ = w.fs.Remove(dir) //nolint:errcheck // the directory may be gone already
			delete(w.added, dir)
		}
	}
	for dir := range need {
		w.add(dir)
	}
}

// targets splits paths into files and source directories with their kinds, and the
// directories to register.
func targets(paths []Path) (files, dirs map[string]Kind, need map[string]bool) {
	files, dirs, need = map[string]Kind{}, map[string]Kind{}, map[string]bool{}
	for _, p := range paths {
		name := filepath.Clean(p.Name)
		if p.Dir {
			dirs[name] |= p.Kind
			need[name] = true
			continue
		}
		files[name] |= p.Kind
		need[filepath.Dir(name)] = true
	}
	return files, dirs, need
}

// add registers dir with fsnotify unless it already is; w.mu is held.
func (w *Watcher) add(dir string) {
	if w.added[dir] {
		return
	}
	if err := w.fs.Add(dir); err != nil {
		w.d.Log.Warn().Str("dir", dir).Err(err).Msg("cannot watch directory")
		return
	}
	w.added[dir] = true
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
			w.d.Log.Warn().Err(err).Msg("file watcher error")
		}
		return ok
	case <-b.timer:
		w.fire(b, out)
		return true
	}
}

// event adds a relevant event to the burst and starts its timer.
func (w *Watcher) event(b *burst, ev fsnotify.Event) {
	k := w.relevant(ev)
	if k == 0 {
		return
	}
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

// relevant returns the kinds an event concerns: a watched file, a YAML file in a source
// directory, or a Kubernetes "..data" swap in a directory with watched files.
func (w *Watcher) relevant(ev fsnotify.Event) Kind {
	if ev.Op == fsnotify.Chmod {
		return 0
	}
	name := filepath.Clean(ev.Name)
	dir, base := filepath.Dir(name), filepath.Base(name)
	w.mu.Lock()
	defer w.mu.Unlock()
	if k, ok := w.files[name]; ok {
		return k
	}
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
