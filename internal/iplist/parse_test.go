package iplist

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	t.Parallel()
	text := `# comment
10.0.0.0/8
192.0.2.7 # inline
1.10.16.0/20 ; SBL256894
  2001:db8::/32
::ffff:198.51.100.0/120
203.0.113.0/24

::ffff:192.0.2.200
`
	table, err := Parse(strings.NewReader(text), 1<<20)
	require.NoError(t, err)
	assert.Equal(t, 6, table.Size4())
	assert.Equal(t, 1, table.Size6())
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "192.0.2.7": true, "192.0.2.8": false, "1.10.31.255": true,
		"2001:db8::1": true, "198.51.100.77": true, "203.0.113.1": true,
		"192.0.2.200": true, "11.0.0.1": false,
	} {
		assert.Equal(t, want, table.Contains(netip.MustParseAddr(ip)), ip)
	}
}

func TestParse_Errors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		text    string
		maxSize int64
		want    string
	}{
		"bad line":   {"10.0.0.1\nnot-an-ip\n", 1 << 20, `line 2: "not-an-ip" is no IP`},
		"two fields": {"10.0.0.1 10.0.0.2\n", 1 << 20, "line 1"},
		"zone":       {"fe80::1%eth0\n", 1 << 20, "line 1"},
		"bad prefix": {"10.0.0.0/33\n", 1 << 20, "line 1"},
		// A line cut while the file is written must not widen the list.
		"host bits": {"10.0.0.1\n203.0.113.0/2", 1 << 20, "line 2: host bits set"},
		"too large": {"10.0.0.1\n10.0.0.2\n", 10, "exceeds max_size"},
		"long line": {strings.Repeat("1", maxLineLength+1), 1 << 20, "token too long"},
		"quote cut": {
			"<html>" + strings.Repeat("x", 1000), 1 << 20,
			`"<html>` + strings.Repeat("x", maxQuoted-6) + `…" is no IP`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(strings.NewReader(tt.text), tt.maxSize)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestParse_ExactlyMaxSize(t *testing.T) {
	t.Parallel()
	text := "10.0.0.1\n"
	table, err := Parse(strings.NewReader(text), int64(len(text)))
	require.NoError(t, err)
	assert.Equal(t, 1, table.Size())
}

func BenchmarkParse(b *testing.B) {
	var sb strings.Builder
	for i := range 100_000 {
		sb.WriteString(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String())
		sb.WriteString("\n")
	}
	text := sb.String()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(strings.NewReader(text), 1<<30); err != nil {
			b.Fatal(err)
		}
	}
}
