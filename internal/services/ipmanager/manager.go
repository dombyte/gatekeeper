// Package ipmanager provides IP list management using bart.Lite for efficient IP lookups.
// It handles loading IP lists from various sources, merging multiple sources per list,
// and providing thread-safe concurrent access to IP matching functionality.
package ipmanager

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/fsnotify/fsnotify"
	"github.com/gaissmai/bart"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// safeOpen opens a file at the given path after validating it against directory traversal.
// It converts the path to an absolute path and cleans it to prevent path traversal attacks.
func safeOpen(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("path cannot be empty")
	}

	// Clean the path to normalize it (removes . and resolves .. where possible)
	cleaned := filepath.Clean(path)

	// Reject paths that start with .. or contain .. as a path component
	// This prevents directory traversal attacks
	if cleaned == ".." || filepath.Base(cleaned) == ".." ||
		path == ".." || strings.HasPrefix(path, "../") ||
		strings.Contains(cleaned, "/..") {
		return nil, fmt.Errorf("path contains directory traversal: %s", path)
	}

	// Get the absolute path
	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, fmt.Errorf("failed to get absolute path: %w", err)
	}

	// Open the file at the validated absolute path
	// #nosec G304 - path is validated: cleaned, traversal-checked, and converted to absolute
	return os.Open(absPath)
}

// IPMatcher provides IP matching using bart.Lite
type IPMatcher struct {
	list *bart.Lite
}

// NewIPMatcher creates a new IP matcher from a bart.Lite
func NewIPMatcher(list *bart.Lite) *IPMatcher {
	return &IPMatcher{
		list: list,
	}
}

// NewIPLite creates a new bart.Lite
func NewIPLite() *bart.Lite {
	return &bart.Lite{}
}

// Contains checks if an IP is in the list
func (m *IPMatcher) Contains(ip netip.Addr) bool {
	return m.list.Contains(ip)
}

// Size returns the number of entries in the list
func (m *IPMatcher) Size() int {
	return m.list.Size()
}

// Insert inserts a prefix into the list and returns a new matcher
// This is used during initialization to build the list immutably
func (m *IPMatcher) Insert(prefix netip.Prefix) *IPMatcher {
	newList := m.list.InsertPersist(prefix)
	return &IPMatcher{list: newList}
}

// Manager provides IP list management with lock-free concurrent reads
type Manager struct {
	// matchers is accessed atomically via atomic.Pointer
	matchersAtomic atomic.Pointer[map[string]*IPMatcher]
	// mu protects writes to matchers
	mu     sync.Mutex
	config map[string]dynamic.IPListConfig
	// fileProcessing tracks which files are currently being processed to avoid duplicate events
	// map[string]time.Time (file path -> last processed time)
	fileProcessing map[string]time.Time
	// fileMu protects the fileProcessing map
	fileMu sync.Mutex
	logger zerolog.Logger
}

// SetLogger sets the logger for the manager (used by factory)
func (m *Manager) SetLogger(logger zerolog.Logger) {
	m.logger = logger
}

// NewIPManager creates a new IP Manager
func NewIPManager(
	ipListConfig map[string]dynamic.IPListConfig,
) (*Manager, error) {
	m := &Manager{
		matchersAtomic: atomic.Pointer[map[string]*IPMatcher]{},
		config:         ipListConfig,
		fileProcessing: make(map[string]time.Time),
		logger:         log.Logger, // Default logger
	}

	// Create initial matchers map
	matchers := make(map[string]*IPMatcher)

	// Load all IP lists
	for name, cfg := range ipListConfig {
		matcher, err := m.loadIPList(name, cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to load IP list '%s': %w", name, err)
		}
		matchers[name] = matcher
	}

	// Atomically store the initial matchers
	m.matchersAtomic.Store(&matchers)

	return m, nil
}

// Contains checks if an IP is in a named list (lock-free read)
func (m *Manager) Contains(listName string, ip netip.Addr) bool {
	// Atomically load the current matchers map
	matchersPtr := m.matchersAtomic.Load()
	if matchersPtr == nil {
		return false
	}

	matcher, ok := (*matchersPtr)[listName]
	if !ok {
		return false
	}
	return matcher.Contains(ip)
}

// Size returns the number of entries in a named list (lock-free read)
func (m *Manager) Size(listName string) int {
	// Atomically load the current matchers map
	matchersPtr := m.matchersAtomic.Load()
	if matchersPtr == nil {
		return 0
	}

	matcher, ok := (*matchersPtr)[listName]
	if !ok {
		return 0
	}
	return matcher.Size()
}

// Reload reloads all IP lists from the provided configuration
func (m *Manager) Reload(ipListConfig map[string]dynamic.IPListConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.config = ipListConfig

	// Create a new matchers map
	newMatchers := make(map[string]*IPMatcher)

	// Reload each list
	for name, cfg := range ipListConfig {
		matcher, err := m.loadIPList(name, cfg)
		if err != nil {
			return fmt.Errorf("failed to reload IP list '%s': %w", name, err)
		}
		newMatchers[name] = matcher
	}

	// Atomically swap the matchers
	m.matchersAtomic.Store(&newMatchers)

	return nil
}

// GetListNames returns the names of all loaded IP lists
func (m *Manager) GetListNames() []string {
	// Atomically load the current matchers map
	matchersPtr := m.matchersAtomic.Load()
	if matchersPtr == nil {
		return []string{}
	}

	names := make([]string, 0, len(*matchersPtr))
	for name := range *matchersPtr {
		names = append(names, name)
	}
	return names
}

// GetSourceFilePaths returns all file paths from IP list sources
// and a mapping from file path to list names
func (m *Manager) GetSourceFilePaths() ([]string, map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var paths []string
	fileToLists := make(map[string][]string)

	for listName, cfg := range m.config {
		for _, source := range cfg {
			if source.File != "" {
				// Get absolute path
				absPath, err := filepath.Abs(source.File)
				if err != nil {
					m.logger.Warn().Err(err).Str("file", source.File).Msg("failed to get absolute path")
					continue
				}
				paths = append(paths, absPath)
				fileToLists[absPath] = append(fileToLists[absPath], listName)
			}
		}
	}
	return paths, fileToLists
}

// StartWatching starts watching all IP list source files for changes
func (m *Manager) StartWatching() {
	filePaths, fileToLists := m.GetSourceFilePaths()
	if len(filePaths) == 0 {
		m.logger.Debug().Msg("no IP list source files to watch")
		return
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		m.logger.Error().Err(err).Msg("failed to create IP list file watcher")
		return
	}

	// Add all files to watch
	for _, path := range filePaths {
		if err := watcher.Add(path); err != nil {
			m.logger.Warn().Err(err).Str("path", path).Msg("failed to watch IP list file")
		}
	}

	m.logger.Debug().Int("count", len(filePaths)).Msg("watching IP list source files")

	go m.watchFiles(watcher, fileToLists)
}

// watchFiles watches for file changes and reloads affected IP lists
func (m *Manager) watchFiles(watcher *fsnotify.Watcher, fileToLists map[string][]string) {
	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			m.processWatcherEvent(event, fileToLists)

		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			m.processWatcherError(err)
		}
	}
}

// processWatcherEvent processes a filesystem event
func (m *Manager) processWatcherEvent(event fsnotify.Event, fileToLists map[string][]string) {
	// Only handle write and create events
	if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
		return
	}

	// Get absolute path for deduplication
	absPath, err := m.getAbsolutePath(event.Name)
	if err != nil {
		return
	}

	// Check and mark file as being processed atomically (deduplication)
	// Use a debounce window of 1 second
	m.fileMu.Lock()
	if lastProcessed, ok := m.fileProcessing[absPath]; ok {
		// If processed within the last second, consider it as being processed
		if time.Since(lastProcessed) < 1*time.Second {
			m.fileMu.Unlock()
			m.logger.Debug().Str("file", absPath).Msg("skipping duplicate file change event")
			return
		}
	}
	// Mark as processing
	m.fileProcessing[absPath] = time.Now()
	m.fileMu.Unlock()

	// Debounce: wait 100ms to ensure the file write is complete
	time.Sleep(100 * time.Millisecond)

	// Handle file change
	m.handleFileChangeEvent(event, nil, fileToLists)
}

// processWatcherError processes a watcher error
func (m *Manager) processWatcherError(err error) {
	m.logger.Error().Err(err).Msg("IP list file watcher error")
}

// handleFileChangeEvent handles a single file change event
func (m *Manager) handleFileChangeEvent(
	event fsnotify.Event,
	watcher *fsnotify.Watcher,
	fileToLists map[string][]string,
) {
	_ = watcher

	absPath, err := m.getAbsolutePath(event.Name)
	if err != nil {
		return
	}

	listNames := fileToLists[absPath]
	if len(listNames) == 0 {
		m.logger.Warn().Str("file", absPath).Msg("changed file not associated with any IP list")
		return
	}

	m.reloadAffectedLists(absPath, listNames)
}

// getAbsolutePath gets the absolute path from a file path
func (m *Manager) getAbsolutePath(filePath string) (string, error) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		m.logger.Warn().Err(err).Str("file", filePath).Msg("failed to get absolute path")
		return "", err
	}
	return absPath, nil
}

// reloadAffectedLists reloads all IP lists affected by a file change
func (m *Manager) reloadAffectedLists(filePath string, listNames []string) {
	for _, listName := range listNames {
		if err := m.ReloadList(listName); err != nil {
			m.logger.Error().Err(err).Str("list", listName).Str("file", filePath).
				Msg("failed to reload IP list")
		} else {
			m.logger.Info().Str("file", filePath).Str("list", listName).Msg("IP list file changed, reloaded")
		}
	}
}

// ReloadList reloads a single IP list by name
func (m *Manager) ReloadList(listName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg, ok := m.config[listName]
	if !ok {
		return fmt.Errorf("IP list '%s' not found", listName)
	}

	// Reload just this one list
	matcher, err := m.loadIPList(listName, cfg)
	if err != nil {
		return fmt.Errorf("failed to reload IP list '%s': %w", listName, err)
	}

	// Get current matchers
	currentMatchersPtr := m.matchersAtomic.Load()
	if currentMatchersPtr == nil {
		return fmt.Errorf("no matchers loaded")
	}

	// Create a new map with the updated list
	newMatchers := make(map[string]*IPMatcher)
	for name, matcher := range *currentMatchersPtr {
		newMatchers[name] = matcher
	}
	newMatchers[listName] = matcher

	// Atomically swap the matchers
	m.matchersAtomic.Store(&newMatchers)

	return nil
}

// ReloadFromConfig reloads all IP lists using the stored configuration
func (m *Manager) ReloadFromConfig() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Create a new matchers map
	newMatchers := make(map[string]*IPMatcher)

	// Reload each list
	for name, cfg := range m.config {
		matcher, err := m.loadIPList(name, cfg)
		if err != nil {
			return fmt.Errorf("failed to reload IP list '%s': %w", name, err)
		}
		newMatchers[name] = matcher
	}

	// Atomically swap the matchers
	m.matchersAtomic.Store(&newMatchers)

	return nil
}

// loadIPList loads an IP list from its configuration
func (m *Manager) loadIPList(_ string, cfg dynamic.IPListConfig) (*IPMatcher, error) {
	// Start with an empty list
	matcher := NewIPMatcher(NewIPLite())

	// Load all sources for this list
	for _, source := range cfg {
		entries, err := m.loadSource(source)
		if err != nil {
			// Continue with other sources on error
			continue
		}
		// Build the list immutably using InsertPersist
		for _, entry := range entries {
			matcher = matcher.Insert(entry)
		}
	}

	return matcher, nil
}

// loadSource loads entries from a source
func (m *Manager) loadSource(source dynamic.IPListSource) ([]netip.Prefix, error) {
	// Handle file source
	if source.File != "" {
		return m.loadFileSource(source.File)
	}

	// Handle remote source (stub for now)
	if source.Remote != "" {
		// Would fetch from remote URL
		return []netip.Prefix{}, nil
	}

	return []netip.Prefix{}, nil
}

// loadFileSource loads entries from a file
func (m *Manager) loadFileSource(path string) ([]netip.Prefix, error) {
	file, err := safeOpen(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			m.logger.Error().Err(err).Str("path", path).Msg("failed to close file")
		}
	}()

	return m.parseFileEntries(file)
}

// parseFileEntries parses entries from a file scanner
func (m *Manager) parseFileEntries(file *os.File) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		prefix, err := m.parseLine(lineNum, scanner.Text())
		if err != nil {
			return nil, err
		}
		if prefix != nil {
			prefixes = append(prefixes, *prefix)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return prefixes, nil
}

// parseLine parses a single line into a prefix
func (m *Manager) parseLine(lineNum int, line string) (*netip.Prefix, error) {
	line = strings.TrimSpace(line)

	// Skip empty lines and comments
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, nil
	}

	// Parse as prefix first
	prefix, err := netip.ParsePrefix(line)
	if err == nil {
		return &prefix, nil
	}

	// Try parsing as IP address
	addr, err := netip.ParseAddr(line)
	if err != nil {
		return nil, fmt.Errorf("line %d: invalid IP or CIDR: %s", lineNum, line)
	}
	prefix = netip.PrefixFrom(addr, addr.BitLen())
	return &prefix, nil
}
