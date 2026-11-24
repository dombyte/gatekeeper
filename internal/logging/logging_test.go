package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew_Stdout(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log, closer, err := New(Settings{Level: "warn", Format: "json"}, &buf)
	require.NoError(t, err)
	log.Info().Msg("hidden")
	log.Warn().Str("k", "v").Msg("shown")
	require.NoError(t, closer.Close())
	assert.NotContains(t, buf.String(), "hidden")
	assert.Contains(t, buf.String(), `"k":"v"`)
	assert.Contains(t, buf.String(), `"time":`)
}

func TestNew_FileAppends(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "gatekeeper.log")
	require.NoError(t, os.WriteFile(path, []byte("existing\n"), 0o600))
	log, closer, err := New(Settings{
		Level: "info", File: path, Rotate: Rotate{MaxSizeMB: 1, Compression: "none"},
	}, nil)
	require.NoError(t, err)
	log.Info().Msg("appended")
	require.NoError(t, closer.Close())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(data), "existing\n")
	assert.Contains(t, string(data), "appended")
}

func TestNew_Invalid(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]Settings{
		"level":  {Level: "verbose"},
		"format": {Level: "info", Format: "xml"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := New(s, &bytes.Buffer{})
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestConsole(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log, err := Console(&buf, "console")
	require.NoError(t, err)
	log.Info().Msg("hello")
	assert.Contains(t, buf.String(), "hello")
	_, err = Console(&buf, "yaml")
	require.ErrorIs(t, err, ErrInvalid)
}
