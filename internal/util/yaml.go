package util

import (
	"path/filepath"
	"strings"
)

// IsYAMLName reports whether name is a visible *.yaml or *.yml file name: the files of a
// source directory, as loaded and as watched.
func IsYAMLName(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return !strings.HasPrefix(name, ".") && (ext == ".yaml" || ext == ".yml")
}
