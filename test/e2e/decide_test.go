//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newClient creates a token with `gatekeeper token` and returns it with its hash.
func (e *env) newClient() (token, hash string) {
	e.t.Helper()
	code, out := e.run("token")
	require.Equal(e.t, 0, code, out)
	m := regexp.MustCompile(`token: (\S+)\nhash:  ([0-9a-f]{64})\n`).FindStringSubmatch(out)
	require.Len(e.t, m, 3, out)
	return m[1], m[2]
}

// clients writes the clients file with the client app (hash) for the policies.
func (e *env) clients(hash, policies string) {
	e.write("policies/clients.yaml",
		fmt.Sprintf("clients:\n  app: {token: %s, policies: [%s]}\n", hash, policies))
}

// decide asks /decide/<policy> for ip with token and returns status and body.
func (e *env) decide(token, policy, body string) (int, string) {
	req, err := http.NewRequest(http.MethodPost, "http://"+e.public+"/decide/"+policy,
		strings.NewReader(body))
	if err != nil {
		return 0, ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, ""
	}
	return resp.StatusCode, string(raw)
}

// TestDecide covers /decide/<policy> for programs without forward auth: the token from
// `gatekeeper token`, its hash in a source file, the answers, the decision log, metrics
// and a token rotation by hot reload.
func TestDecide(t *testing.T) {
	e := newEnv(t)
	token, hash := e.newClient()
	e.clients(hash, "shop, api")
	p := e.start()
	answer := regexp.MustCompile(`^\{"allowed":(true|false),"ref":"([0-9a-f]{16})"\}\n$`)

	status, body := e.decide(token, "shop", `{"ip":"100.64.1.1"}`)
	assert.Equal(t, 200, status)
	assert.Regexp(t, `^\{"allowed":true,`, body)
	status, body = e.decide(token, "shop", `{"ip":"198.18.0.1"}`)
	assert.Equal(t, 403, status)
	m := answer.FindStringSubmatch(body)
	require.NotNil(t, m, body)
	assert.Equal(t, "false", m[1])
	assert.Contains(t, p.out.String(), `"ref":"`+m[2]+`"`, "the log line has the reference")
	assert.Contains(t, p.out.String(), `"client":"app"`)
	assert.NotContains(t, p.out.String(), token)

	status, _ = e.decide(token, "api", `{"ip":"198.18.0.1","headers":{"X-Api-Key":"`+
		apiKey+`"}}`)
	assert.Equal(t, 200, status, "headers in the body are matched")
	status, _ = e.decide(token, "admin", `{"ip":"192.0.2.10"}`)
	assert.Equal(t, 403, status, "a policy the client may not ask for is a deny")
	status, _ = e.decide(token, "shop", `{"ip":"x"}`)
	assert.Equal(t, 403, status, "a bad body is a deny")
	status, body = e.decide("wrong", "shop", `{"ip":"100.64.1.1"}`)
	assert.Equal(t, 401, status)
	assert.Empty(t, body)
	status, _ = e.decide(hash, "shop", `{"ip":"100.64.1.1"}`)
	assert.Equal(t, 401, status, "the configured hash is no token")
	assert.Equal(t, 2.0, e.metric(`gatekeeper_requests_total{decision="allow",`+
		`endpoint="decide",ip_version="4",reason="rule"}`))

	next, nextHash := e.newClient()
	e.clients(nextHash, "shop")
	require.Eventually(t, func() bool {
		status, _ := e.decide(next, "shop", `{"ip":"100.64.1.1"}`)
		return status == 200
	}, waitFor, tick, "the new token is applied")
	status, _ = e.decide(token, "shop", `{"ip":"100.64.1.1"}`)
	assert.Equal(t, 401, status, "the old token is gone")
}
