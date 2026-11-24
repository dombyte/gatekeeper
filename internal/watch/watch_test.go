package watch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

func start(t *testing.T, paths []Path) (*Watcher, chan Kind) {
	t.Helper()
	w, err := New(Deps{Clock: clocktest.New(time.Now()), Log: zerolog.Nop()}, time.Second)
	require.NoError(t, err)
	w.Set(paths)
	out := make(chan Kind, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, out) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})
	return w, out
}

// waitFor receives notifications until want has been reported. One file operation
// may cause several events and so several notifications with the immediate fake clock.
func waitFor(t *testing.T, out chan Kind, want Kind) {
	t.Helper()
	var got Kind
	deadline := time.After(5 * time.Second)
	for got&want != want {
		select {
		case k := <-out:
			got |= k
		case <-deadline:
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestWatcher_FileAndAtomicSave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	write(t, cfg, "a")
	_, out := start(t, []Path{{Name: cfg, Kind: KindConfig}})

	write(t, cfg, "b")
	waitFor(t, out, KindConfig)

	// An editor-style save: write a temp file, rename it over the original.
	tmp := filepath.Join(dir, ".config.yaml.swp")
	write(t, tmp, "c")
	require.NoError(t, os.Rename(tmp, cfg))
	waitFor(t, out, KindConfig)
}

func TestWatcher_Relevant(t *testing.T) {
	t.Parallel()
	w, err := New(Deps{Clock: clocktest.New(time.Now()), Log: zerolog.Nop()}, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.fs.Close() })
	w.Set([]Path{
		{Name: "/etc/gk/config.yaml", Kind: KindConfig},
		{Name: "/etc/gk/lists/admins.txt", Kind: KindList},
		{Name: "/etc/gk/policies", Kind: KindConfig, Dir: true},
		{Name: "/data/geo.mmdb", Kind: KindGeoIP},
	})
	for name, want := range map[string]Kind{
		"/etc/gk/config.yaml":         KindConfig,
		"/etc/gk/lists/admins.txt":    KindList,
		"/etc/gk/lists/other.txt":     0,
		"/etc/gk/gatekeeper.log":      0,
		"/etc/gk/policies/a.yaml":     KindConfig,
		"/etc/gk/policies/a.txt":      0,
		"/etc/gk/policies/.a.yaml.sw": 0,
		"/etc/gk/..data":              KindConfig,
		"/etc/gk/policies/..data":     KindConfig,
		"/data/..2026_11_13":          KindGeoIP,
		"/elsewhere/config.yaml":      0,
	} {
		assert.Equal(t, want, w.relevant(fsnotify.Event{Name: name, Op: fsnotify.Write}), name)
	}
}

func TestWatcher_SourceDirAndKubernetesSwap(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	geo := filepath.Join(dir, "country.mmdb")
	write(t, geo, "x")
	sources := filepath.Join(dir, "policies")
	require.NoError(t, os.Mkdir(sources, 0o750))
	_, out := start(t, []Path{
		{Name: geo, Kind: KindGeoIP}, {Name: sources, Kind: KindConfig, Dir: true},
	})

	write(t, filepath.Join(sources, "new.yaml"), "routes: []")
	waitFor(t, out, KindConfig)

	write(t, filepath.Join(dir, "..data_tmp"), "")
	require.NoError(t, os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")))
	waitFor(t, out, KindGeoIP)
}

func TestWatcher_SetReplacesPaths(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	fa, fb := filepath.Join(a, "a.txt"), filepath.Join(b, "b.txt")
	write(t, fa, "1")
	write(t, fb, "1")
	w, out := start(t, []Path{{Name: fa, Kind: KindList}})
	w.Set([]Path{{Name: fb, Kind: KindList}, {Name: "/does/not/exist/x", Kind: KindList}})
	w.mu.Lock()
	assert.Equal(t, map[string]bool{b: true, filepath.Dir(b): true}, w.added)
	w.mu.Unlock()
	write(t, fb, "2")
	waitFor(t, out, KindList)
}

func TestWatcher_ReplacedDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	lists := filepath.Join(root, "lists")
	require.NoError(t, os.Mkdir(lists, 0o750))
	file := filepath.Join(lists, "block.txt")
	write(t, file, "1")
	w, out := start(t, []Path{{Name: file, Kind: KindList}})
	w.mu.Lock()
	assert.True(t, w.added[root], "the parent is watched")
	w.mu.Unlock()

	// A deployment that swaps the directory: the watch must follow the new directory.
	staged := filepath.Join(root, "lists.new")
	require.NoError(t, os.Mkdir(staged, 0o750))
	write(t, filepath.Join(staged, "block.txt"), "2")
	require.NoError(t, os.Rename(lists, filepath.Join(root, "lists.old")))
	require.NoError(t, os.Rename(staged, lists))
	waitFor(t, out, KindList)
	require.Eventually(t, func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.added[lists]
	}, 5*time.Second, 10*time.Millisecond)
}

func TestWatcher_ReplacedRelevant(t *testing.T) {
	t.Parallel()
	w, err := New(Deps{Clock: clocktest.New(time.Now()), Log: zerolog.Nop()}, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.fs.Close() })
	root := t.TempDir()
	lists := filepath.Join(root, "lists")
	require.NoError(t, os.Mkdir(lists, 0o750))
	w.Set([]Path{{Name: filepath.Join(lists, "a.txt"), Kind: KindList}})

	require.NoError(t, os.Rename(lists, filepath.Join(root, "old")))
	assert.Equal(t, KindList, w.relevant(fsnotify.Event{Name: lists, Op: fsnotify.Rename}))
	assert.False(t, w.added[lists], "a missing directory cannot be watched")

	require.NoError(t, os.Mkdir(lists, 0o750))
	assert.Equal(t, KindList, w.relevant(fsnotify.Event{Name: lists, Op: fsnotify.Create}))
	assert.True(t, w.added[lists], "the new directory is watched")
	assert.Zero(t, w.relevant(fsnotify.Event{Name: lists, Op: fsnotify.Write}))
}

func TestWatcher_SymlinkTarget(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	targetDir := filepath.Join(root, "shared")
	require.NoError(t, os.Mkdir(targetDir, 0o750))
	target := filepath.Join(targetDir, "block.txt")
	write(t, target, "1")
	link := filepath.Join(root, "conf", "block.txt")
	require.NoError(t, os.Mkdir(filepath.Dir(link), 0o750))
	require.NoError(t, os.Symlink(target, link))
	_, out := start(t, []Path{{Name: link, Kind: KindList}})

	write(t, target, "2")
	waitFor(t, out, KindList)
}

func TestWatcher_OverflowReloadsEverything(t *testing.T) {
	t.Parallel()
	w, err := New(Deps{Clock: clocktest.New(time.Now()), Log: zerolog.Nop()}, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.fs.Close() })
	var b burst
	w.failed(&b, errors.New("other"))
	assert.Zero(t, b.pending)
	w.failed(&b, fsnotify.ErrEventOverflow)
	assert.Equal(t, allKinds, b.pending)
}

func TestKind(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "config", (KindConfig | KindList).String())
	assert.Equal(t, "list", (KindList | KindGeoIP).String())
	assert.Equal(t, "geoip", KindGeoIP.String())
	assert.Equal(t, "none", Kind(0).String())
	assert.Zero(t, (&Watcher{}).relevant(fsnotify.Event{Name: "/x", Op: fsnotify.Chmod}))
	assert.True(t, isYAML("a.YML"))
	assert.False(t, isYAML(".a.yaml"))
}

func TestNew_MissingDependency(t *testing.T) {
	t.Parallel()
	_, err := New(Deps{}, time.Second)
	require.ErrorIs(t, err, ErrMissingDependency)
}
