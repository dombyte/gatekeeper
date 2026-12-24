package main

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadTestEvents(t *testing.T) {
	t.Parallel()
	const (
		run  = `{"Action":"run","Test":"TestA"}` + "\n"
		pass = `{"Action":"pass","Test":"TestA","Elapsed":1.5}` + "\n"
		fail = `{"Action":"fail","Test":"TestA","Elapsed":1.5}` + "\n"
		ok   = `{"Action":"pass"}` + "\n"
	)
	cases := []struct {
		name, in, row string
		ok            bool
	}{
		{"passed", run + pass + ok, "| `TestA` | pass | 1.50 s |", true},
		{"failed test", run + fail + `{"Action":"fail"}`, "| `TestA` | fail |", false},
		{"build error", `{"Action":"build-fail"}`, "**FAILED**", false},
		{"cut off", run + pass, "**FAILED**", false},
		{"cut off in a test", run, "| `TestA` | no result |", false},
		{"not JSON", "go: cannot find module", "**FAILED**", false},
		{"no input", "", "**FAILED**", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := readTestEvents(strings.NewReader(c.in), io.Discard)
			require.NoError(t, err)
			assert.Equal(t, c.ok, got.ok())
			assert.Contains(t, got.markdown("v1", "2026-01-01"), c.row)
		})
	}
}
