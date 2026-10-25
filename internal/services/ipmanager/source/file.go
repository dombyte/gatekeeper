package source

import (

	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/gaissmai/bart"
)

// FileLoader loads IP lists from files
type FileLoader struct {
	maxSize int // in bytes
}

// NewFileLoader creates a new file loader with the specified max size
func NewFileLoader(maxSize int) *FileLoader {
	return &FileLoader{
		maxSize: maxSize,
	}
}

// Load loads IP entries from a file
func (l *FileLoader) Load(path string) (*bart.Lite, error) {
	fileInfo, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to stat file: %w", err)
	}

	// Check file size
	if l.maxSize > 0 && int(fileInfo.Size()) > l.maxSize {
		return nil, fmt.Errorf("file too large: %d bytes (max: %d)", fileInfo.Size(), l.maxSize)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	list := &bart.Lite{}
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
		prefix, parseErr := netip.ParsePrefix(line)
		if parseErr == nil {
			list.Insert(prefix)
			continue
		}

		// Try parsing as IP address
		addr, addrErr := netip.ParseAddr(line)
		if addrErr != nil {
			return nil, fmt.Errorf("line %d: invalid IP or CIDR: %s", lineNum, line)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
		list.Insert(prefix)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return list, nil
}

// LoadString loads IP entries from a string
func LoadString(data string) (*bart.Lite, error) {
	list := &bart.Lite{}
	lines := strings.Split(data, "\n")

	for i, line := range lines {
		line = strings.TrimSpace(line)

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse as prefix first
		prefix, parseErr := netip.ParsePrefix(line)
		if parseErr == nil {
			list.Insert(prefix)
			continue
		}

		// Try parsing as IP address
		addr, addrErr := netip.ParseAddr(line)
		if addrErr != nil {
			return nil, fmt.Errorf("line %d: invalid IP or CIDR: %s", i+1, line)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
		list.Insert(prefix)
	}

	return list, nil
}
