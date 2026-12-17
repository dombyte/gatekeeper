package util

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsYAMLName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"a.yaml": true, "a.YML": true, ".a.yaml": false, "a.txt": false, "yaml": false,
	} {
		assert.Equal(t, want, IsYAMLName(name), name)
	}
}
