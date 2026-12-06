package config

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// clients checks every client: a valid name, a token hash and at least one known
// policy. Two clients with the same hash would make the client of a request ambiguous.
func (v *validator) clients() {
	seen := map[string]string{}
	for _, c := range v.cfg.Clients {
		path := "clients." + c.Name
		v.name(c.File, path, c.Name)
		v.tokenHash(c.File, path+".token", c.Token)
		if first, ok := seen[strings.ToLower(c.Token)]; ok && c.Token != "" {
			v.addf(c.File, path+".token", "same token as client %q", first)
		}
		seen[strings.ToLower(c.Token)] = c.Name
		if len(c.Policies) == 0 {
			v.addf(c.File, path+".policies", "needs at least one policy")
		}
		for i, name := range c.Policies {
			if !v.hasPolicy(name) {
				v.addf(c.File, indexPath(path+".policies", i), "unknown policy %q", name)
			}
		}
	}
}

// tokenHash reports a value that is not a hex encoded SHA-256.
func (v *validator) tokenHash(file, path, s string) {
	if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size {
		v.addf(file, path, "must be the SHA-256 of the token (%d hex digits, printed by "+
			"gatekeeper token), never the token itself", 2*sha256.Size) //nolint:mnd // 2 per byte
	}
}
