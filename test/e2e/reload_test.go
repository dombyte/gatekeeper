//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRejectedConfig: a configuration naming a list file that is not there yet keeps the
// old state, the instance healthy and the failure reported across list reloads, and is
// applied when the file arrives.
func TestRejectedConfig(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	late := fwd{policy: "late", xff: "198.51.100.200"}
	e.write("policies/late.yaml", "lists: {late: [{file: ../lists/late.txt}]}\n"+
		"policies: {late: [{allow: {list: late}}]}\n")
	ok := "gatekeeper_last_reload_successful"
	require.Eventually(t, func() bool { return e.metric(ok) == 0 }, 10*time.Second,
		50*time.Millisecond)

	code, out := e.run("healthcheck", "--config", e.path("config.yaml"))
	assert.Equal(t, 0, code, out)

	listReloads := `gatekeeper_reloads_total{result="success",trigger="list"}`
	e.write("lists/admins.txt", "192.0.2.99\n")
	require.Eventually(t, func() bool { return e.metric(listReloads) == 1 }, 10*time.Second,
		50*time.Millisecond)
	assert.Zero(t, e.metric(ok), "a list reload does not hide the rejected configuration")

	e.write("lists/late.txt", "198.51.100.200\n")
	e.eventually(late, 200, "applied once the file is there")
	assert.EqualValues(t, 1, e.metric(ok))
	_, err := p.stop()
	require.NoError(t, err)
}

// TestRejectedConfigMissingSource: a source directory that appears after the
// configuration naming it is picked up, and a main file that is no YAML keeps the
// instance healthy.
func TestRejectedConfigMissingSource(t *testing.T) {
	e := newEnv(t)
	p := e.start()
	main := e.mainConfig("60s")
	e.write("config.yaml", strings.Replace(main, "path: policies", "path: policies}, {path: more", 1))
	ok := "gatekeeper_last_reload_successful"
	require.Eventually(t, func() bool { return e.metric(ok) == 0 }, 10*time.Second,
		50*time.Millisecond)

	e.write("more/x.yaml", "policies: {more: [{allow: always}]}\n")
	e.eventually(fwd{policy: "more", xff: "198.51.100.1"}, 200, "applied once it is there")

	e.write("config.yaml", main+"broken: [\n")
	require.Eventually(t, func() bool { return e.metric(ok) == 0 }, 10*time.Second,
		50*time.Millisecond)
	code, out := e.run("healthcheck", "--config", e.path("config.yaml"))
	assert.Equal(t, 0, code, out)
	_, err := p.stop()
	require.NoError(t, err)
}
