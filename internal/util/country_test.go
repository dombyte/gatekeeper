package util

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCountry(t *testing.T) {
	t.Parallel()
	de, ok := PackCountry("DE")
	assert.True(t, ok)
	assert.Equal(t, "DE", UnpackCountry(de))
	assert.Equal(t, 3*26+4, CountryIndex(de))
	zz, _ := PackCountry("ZZ")
	assert.Equal(t, CountryCount-1, CountryIndex(zz))
	aa, _ := PackCountry("AA")
	assert.Equal(t, 0, CountryIndex(aa))
	for _, bad := range []string{"de", "D", "DEU", "D1", ""} {
		_, ok := PackCountry(bad)
		assert.False(t, ok, bad)
	}
	assert.Empty(t, UnpackCountry(0))
}
