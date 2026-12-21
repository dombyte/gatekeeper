package util

import "os"

// SameVersion reports whether b is the same, unchanged file as a: identity, size and
// modification time. A nil a is no file, so never the same.
func SameVersion(a, b os.FileInfo) bool {
	return a != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
