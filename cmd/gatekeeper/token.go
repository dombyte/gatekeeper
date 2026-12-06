package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/spf13/cobra"
)

// tokenCommand prints a new client token and its SHA-256, which goes into the
// configuration as clients.<name>.token.
func (c *cli) tokenCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "token",
		Short: "Create a client token for /decide and print it with its SHA-256",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			token := rand.Text() // 128 random bits: a hash of it cannot be guessed back
			sum := sha256.Sum256([]byte(token))
			hash := hex.EncodeToString(sum[:])
			_, err := fmt.Fprintf(c.stdout, "token: %s\nhash:  %s\n\n"+
				"Give the token to the program (Authorization: Bearer <token>);\n"+
				"put only the hash into the configuration (clients.<name>.token).\n", token, hash)
			return err
		},
	}
}
