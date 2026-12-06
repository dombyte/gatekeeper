package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Hashes of tokens in the tests (64 hex digits each).
const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

const clientPolicies = "policies:\n  web: [{allow: always}]\n  mail: [{allow: always}]\n"

func TestLoad_Clients(t *testing.T) {
	t.Parallel()
	cfg, err := load(t, map[string]string{
		"config.yaml": minimal + clientPolicies + "sources: [{path: clients.yaml}]\n" +
			"clients:\n  web-app: {token: " + hashA + ", policies: web}\n",
		"clients.yaml": "clients:\n  mail-server: {token: " + hashB +
			", policies: [mail, web]}\n",
	}, nil)
	require.NoError(t, err)
	require.Len(t, cfg.Clients, 2)
	mail, web := cfg.Clients[0], cfg.Clients[1]
	assert.Equal(t, "mail-server", mail.Name)
	assert.Equal(t, "clients.yaml", filepath.Base(mail.File))
	assert.Equal(t, StringList{"mail", "web"}, mail.Policies)
	assert.Equal(t, "web-app", web.Name)
	assert.Equal(t, hashA, web.Token)
	assert.Equal(t, StringList{"web"}, web.Policies)
}

func TestLoad_ClientErrors(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		clients string
		more    string
		want    string
	}{
		"no hash":    {clients: "c: {policies: web}", want: "clients.c.token: must be the SHA-256"},
		"short hash": {clients: "c: {token: abc, policies: web}", want: "64 hex digits"},
		// The token itself is refused: only its hash belongs in the configuration.
		"plain token":    {clients: "c: {token: secret, policies: web}", want: "never the token itself"},
		"no policies":    {clients: "c: {token: " + hashA + "}", want: "c.policies: needs at least one"},
		"empty policies": {clients: "c: {token: " + hashA + ", policies: []}", want: "needs at least one"},
		"unknown policy": {
			clients: "c: {token: " + hashA + ", policies: [web, x]}",
			want:    `clients.c.policies[1]: unknown policy "x"`,
		},
		"bad name": {
			clients: "Web: {token: " + hashA + ", policies: web}",
			want:    `clients.Web: "Web" must be lowercase`,
		},
		"same token": {
			clients: "a: {token: " + hashA + ", policies: web}\n" +
				"  b: {token: " + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
				", policies: web}",
			want: `clients.b.token: same token as client "a"`,
		},
		"null hash": {clients: "c: {token: ~, policies: web}", want: "c.token"},
		"duplicate across files": {
			clients: "c: {token: " + hashA + ", policies: web}",
			more:    "clients:\n  c: {token: " + hashB + ", policies: web}\n",
			want:    `more.yaml: clients.c: client "c" is already defined in`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				"config.yaml": minimal + clientPolicies +
					"sources: [{path: more.yaml}]\nclients:\n  " + tt.clients + "\n",
				"more.yaml": tt.more,
			}
			if tt.more == "" {
				files["more.yaml"] = "lists: {}\n"
			}
			_, err := load(t, files, nil)
			require.ErrorIs(t, err, ErrInvalid)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}
