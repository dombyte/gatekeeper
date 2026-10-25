package ipmanager

import (

	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/gaissmai/bart"
	"github.com/dombyte/gatekeeper/internal/config/dynamic"
)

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

// Insert inserts a prefix into the list
func (m *IPMatcher) Insert(prefix netip.Prefix) {
	m.list.Insert(prefix)
}

// Manager provides IP list management
type Manager struct {
	matchers map[string]*IPMatcher
	mu       sync.RWMutex
	config   map[string]dynamic.IPListConfig
}

// NewIPManager creates a new IP Manager
func NewIPManager(ipListConfig map[string]dynamic.IPListConfig) (*Manager, error) {
	m := &Manager{
		matchers: make(map[string]*IPMatcher),
		config:   ipListConfig,
	}

	// Load all IP lists
	for name, cfg := range ipListConfig {
		if err := m.loadIPList(name, cfg); err != nil {
			return nil, fmt.Errorf("failed to load IP list '%s': %w", name, err)
		}
	}

	return m, nil
}

// Contains checks if an IP is in a named list
func (m *Manager) Contains(listName string, ip netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	matcher, ok := m.matchers[listName]
	if !ok {
		return false
	}
	return matcher.Contains(ip)
}

// Size returns the number of entries in a named list
func (m *Manager) Size(listName string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	matcher, ok := m.matchers[listName]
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

	// Reload each list
	for name, cfg := range ipListConfig {
		if err := m.loadIPList(name, cfg); err != nil {
			return fmt.Errorf("failed to reload IP list '%s': %w", name, err)
		}
	}

	// Remove lists that are no longer in config
	for name := range m.matchers {
		if _, ok := ipListConfig[name]; !ok {
			delete(m.matchers, name)
		}
	}

	return nil
}

// GetListNames returns the names of all loaded IP lists
func (m *Manager) GetListNames() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	names := make([]string, 0, len(m.matchers))
	for name := range m.matchers {
		names = append(names, name)
	}
	return names
}

// loadIPList loads an IP list from its configuration
func (m *Manager) loadIPList(name string, cfg dynamic.IPListConfig) error {
	l := NewIPLite()

	// Load all sources for this list
	for _, source := range cfg {
		entries, err := m.loadSource(source)
		if err != nil {
			// Continue with other sources on error
			continue
		}
		for _, entry := range entries {
			l.Insert(entry)
		}
	}

	m.matchers[name] = NewIPMatcher(l)
	return nil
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
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	var prefixes []netip.Prefix
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse as prefix first
		prefix, err := netip.ParsePrefix(line)
		if err == nil {
			prefixes = append(prefixes, prefix)
			continue
		}

		// Try parsing as IP address
		addr, err := netip.ParseAddr(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid IP or CIDR: %s", lineNum, line)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
		prefixes = append(prefixes, prefix)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return prefixes, nil
}
