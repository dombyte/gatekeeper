package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admins.txt"), []byte("192.0.2.1\n"), 0o600))
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`version: 1
trusted_proxies: [127.0.0.1]
lists: {admins: [{file: admins.txt}]}
policies:
  admin: [{name: admins, allow: {list: admins}}]
`), 0o600))
	return path
}

func execute(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRun_Version(t *testing.T) {
	t.Parallel()
	code, out, _ := execute(t, "version")
	assert.Equal(t, exitOK, code)
	assert.Contains(t, out, "gatekeeper dev")
}

func TestRun_NoCommand(t *testing.T) {
	t.Parallel()
	code, out, _ := execute(t)
	assert.Equal(t, exitError, code)
	assert.Contains(t, out, "Usage:")
}

func TestRun_Validate(t *testing.T) {
	t.Parallel()
	code, out, _ := execute(t, "validate", "-c", writeConfig(t))
	assert.Equal(t, exitOK, code)
	assert.Contains(t, out, "allow admins")
	assert.Contains(t, out, "admins")

	code, _, errOut := execute(t, "validate", "-c", filepath.Join(t.TempDir(), "none.yaml"))
	assert.Equal(t, exitError, code)
	assert.Contains(t, errOut, "error:")
}

// The list sources are printed like in logs and metrics: URLs without user info and
// query, which may hold credentials.
func TestRun_ValidateRedactsURLs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`version: 1
trusted_proxies: [127.0.0.1]
lists:
  feed: [{url: "https://user:pass@feed.example/drop.txt?token=secret"}]
policies:
  r: [{deny: {list: feed}}]
`), 0o600))
	code, out, _ := execute(t, "validate", "-c", path)
	assert.Equal(t, exitOK, code)
	assert.Contains(t, out, "https://feed.example/drop.txt")
	assert.NotContains(t, out, "secret")
	assert.NotContains(t, out, "pass")
}

func TestRun_Check(t *testing.T) {
	t.Parallel()
	path := writeConfig(t)
	code, out, _ := execute(t, "check", "-c", path, "--policy", "admin", "--ip", "192.0.2.1",
		"--header", "X-A=b")
	assert.Equal(t, exitOK, code)
	assert.Contains(t, out, `"allowed": true`)

	code, out, _ = execute(t, "check", "-c", path, "--policy", "admin", "--ip", "192.0.2.2")
	assert.Equal(t, exitDenied, code)
	assert.Contains(t, out, `"reason": "default_deny"`)

	code, _, errOut := execute(t, "check", "-c", path, "--policy", "admin", "--ip", "192.0.2.2",
		"--header", "bad")
	assert.Equal(t, exitError, code)
	assert.Contains(t, errOut, "expected Name=value")

	code, _, _ = execute(t, "check", "-c", path, "--policy", "admin")
	assert.Equal(t, exitError, code, "--ip is required")
	code, _, errOut = execute(t, "check", "-c", path, "--ip", "192.0.2.1")
	assert.Equal(t, exitError, code, "--policy is required")
	assert.Contains(t, errOut, `"policy" not set`)
}

func TestRun_BadLogFormat(t *testing.T) {
	t.Parallel()
	code, _, errOut := execute(t, "version", "--log-format", "xml")
	assert.Equal(t, exitError, code)
	assert.Contains(t, errOut, "format")
}

func TestRun_ServeConfigError(t *testing.T) {
	t.Parallel()
	code, _, errOut := execute(t, "serve", "-c", filepath.Join(t.TempDir(), "none.yaml"))
	assert.Equal(t, exitError, code)
	assert.Contains(t, errOut, "none.yaml")
}

func TestRun_HealthcheckDown(t *testing.T) {
	t.Parallel()
	code, _, _ := execute(t, "healthcheck", "-c", writeConfig(t))
	assert.Equal(t, exitError, code)
}
