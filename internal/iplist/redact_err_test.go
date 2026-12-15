package iplist

import (
	"errors"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A fetch error is logged and shown on /debug/state: the URL in it may hold credentials.
func TestRedactErr(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	err := redactErr(&url.Error{Op: "Get", URL: "https://u:pw@h.test/l?token=s3cr3t", Err: boom})
	assert.ErrorIs(t, err, boom)
	assert.Equal(t, "Get https://h.test/l: boom", err.Error())
	assert.Equal(t, boom, redactErr(boom))
}
