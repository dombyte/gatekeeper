package util

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSameVersion(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "f")
	stat := func(content string) os.FileInfo {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		info, err := os.Stat(path)
		require.NoError(t, err)
		return info
	}
	a := stat("x")
	assert.True(t, SameVersion(a, a))
	assert.False(t, SameVersion(nil, a))
	assert.False(t, SameVersion(a, stat("xy")))
}
