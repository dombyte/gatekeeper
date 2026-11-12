package util

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePrefix(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"10.0.0.1":             "10.0.0.1/32",
		"10.1.2.3/8":           "10.0.0.0/8",
		"2001:db8::1":          "2001:db8::1/128",
		"::ffff:192.0.2.1":     "192.0.2.1/32",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
		"::ffff:0:0/80":        "::/80",
	} {
		got, err := ParsePrefix(in)
		require.NoError(t, err, in)
		assert.Equal(t, netip.MustParsePrefix(want), got, in)
	}
	for _, in := range []string{"fe80::1%eth0", "x", "10.0.0.0/33", ""} {
		_, err := ParsePrefix(in)
		assert.Error(t, err, in)
	}
}
