package config

// RestartFields returns the restart-only settings (format version, listeners, log output)
// that differ between the running configuration and next; a reload keeps their running
// values.
func RestartFields(running, next *Config) []string {
	r, n := running.Log, next.Log
	checks := []struct {
		name    string
		changed bool
	}{
		{"version", running.Version != next.Version},
		{"server", running.Server != next.Server},
		{"admin", running.Admin != next.Admin},
		{"log.level", r.Level != n.Level},
		{"log.format", r.Format != n.Format},
		{"log.file", r.File != n.File},
		{"log.rotate", r.Rotate != n.Rotate},
	}
	var out []string
	for _, c := range checks {
		if c.changed {
			out = append(out, c.name)
		}
	}
	return out
}
