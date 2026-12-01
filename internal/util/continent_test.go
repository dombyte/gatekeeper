package util

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContinent(t *testing.T) {
	t.Parallel()
	seen := map[uint8]bool{}
	for _, code := range []string{"AF", "AN", "AS", "EU", "NA", "OC", "SA"} {
		packed, ok := PackContinent(code)
		assert.True(t, ok, code)
		assert.NotZero(t, packed, code)
		assert.LessOrEqual(t, int(packed), ContinentCount, code)
		assert.Equal(t, code, UnpackContinent(packed))
		seen[packed] = true
	}
	assert.Len(t, seen, ContinentCount)
	for _, bad := range []string{"", "E", "eu", "EUR", "FN", "NE", "UN"} {
		_, ok := PackContinent(bad)
		assert.False(t, ok, bad)
	}
	assert.Empty(t, UnpackContinent(0))
	assert.Empty(t, UnpackContinent(8))
	assert.Equal(t, "AF, AN, AS, EU, NA, OC, SA", ContinentList())
}
