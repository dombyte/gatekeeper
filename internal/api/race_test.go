//go:build race

package api_test

// raceEnabled: the race detector makes sync.Pool drop items, so allocation counts of
// pooled code are not exact.
const raceEnabled = true
