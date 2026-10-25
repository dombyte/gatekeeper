package dynamic

import (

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

			// Only handle write and create events
			if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}

			// Debounce: wait 100ms to ensure the file write is complete
			time.Sleep(100 * time.Millisecond)

			// Check if the event is for our file
			if event.Name != w.path {
				continue
			}

			// Reload config
			cfg, err := LoadConfig(w.path)
			if err != nil {
				log.Error().Err(err).Str("path", w.path).Msg("failed to reload config")
				continue
			}

			// Validate config
			if err := Validate(cfg); err != nil {
				log.Error().Err(err).Str("path", w.path).Msg("invalid config after reload")
				continue
			}

			// Call the callback
			if err := w.callback(cfg); err != nil {
				log.Error().Err(err).Msg("callback error")
			}

		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			log.Error().Err(err).Msg("file watcher error")
		}
	}
}

// Close stops watching the file
func (w *Watcher) Close() error {
	if w.watcher != nil {
		return w.watcher.Close()
	}
	return nil
}
