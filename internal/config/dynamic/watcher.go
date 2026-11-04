package dynamic

import (
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog/log"
)

// Watcher watches a file for changes and triggers a callback on change
type Watcher struct {
	path      string
	callback  func(*Config) error
	watcher   *fsnotify.Watcher
	lastCheck time.Time
	// processing tracks if the file is currently being processed to avoid duplicate events
	processing bool
	// mu protects the processing flag
	mu sync.Mutex
	// lastProcessed tracks when the file was last processed for debouncing
	lastProcessed time.Time
}

// NewWatcher creates a new file watcher
func NewWatcher(path string, callback func(*Config) error) *Watcher {
	return &Watcher{
		path:     path,
		callback: callback,
	}
}

// Watch starts watching the file for changes
func (w *Watcher) Watch() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	w.watcher = watcher

	// Add the file to watch
	if err := watcher.Add(w.path); err != nil {
		return err
	}

	log.Debug().Str("path", w.path).Msg("watching file for changes")

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			w.processEvent(event)

		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			w.processError(err)
		}
	}
}

// processEvent processes a filesystem event
func (w *Watcher) processEvent(event fsnotify.Event) {
	// Only handle write and create events
	if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
		return
	}

	// Check if the event is for our file
	if event.Name != w.path {
		return
	}

	// Check if this file is already being processed (deduplication)
	// Use a debounce window of 1 second
	w.mu.Lock()
	if w.processing {
		w.mu.Unlock()
		return
	}
	if time.Since(w.lastProcessed) < 1*time.Second {
		w.mu.Unlock()
		return
	}
	w.processing = true
	w.lastProcessed = time.Now()
	w.mu.Unlock()

	// Mark as not processing when done
	defer func() {
		w.mu.Lock()
		w.processing = false
		w.mu.Unlock()
	}()

	// Debounce: wait 100ms to ensure the file write is complete
	time.Sleep(100 * time.Millisecond)

	w.reloadAndNotify()
}

// processError processes a watcher error
func (w *Watcher) processError(err error) {
	log.Error().Err(err).Msg("file watcher error")
}

// reloadAndNotify reloads the config and calls the callback
func (w *Watcher) reloadAndNotify() {
	// Reload config
	cfg, err := LoadConfig(w.path)
	if err != nil {
		log.Error().Err(err).Str("path", w.path).Msg("failed to reload config")
		return
	}

	// Validate config
	if err := Validate(cfg); err != nil {
		log.Error().Err(err).Str("path", w.path).Msg("invalid config after reload")
		return
	}

	// Call the callback
	if err := w.callback(cfg); err != nil {
		log.Error().Err(err).Msg("callback error")
	}
}
