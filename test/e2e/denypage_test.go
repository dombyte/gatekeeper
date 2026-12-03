//go:build e2e

package e2e

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pageSettings = `request: {id_header: X-Request-Id}
response:
  deny_page:
    template: pages/denied.html
    data: {title: Access denied}
    policies:
      admin: {data: {title: Admins only}}
`

// TestDenyPage covers the HTML deny page: content negotiation, the request values and
// the reference in the decision log, the policy page, /denied/<policy> and hot reload of
// the template.
func TestDenyPage(t *testing.T) {
	e := newEnv(t)
	e.write("pages/denied.html",
		"<h1>{{.Data.title}}</h1><p>{{.ClientIP}} {{.Ref}}</p>")
	e.write("config.yaml", e.mainConfig("60s")+pageSettings)
	p := e.start()
	html := map[string]string{"Accept": "text/html"}
	withID := map[string]string{"Accept": "text/html", "X-Request-Id": "req-42"}

	status, body := e.verifyWith(http.DefaultClient,
		fwd{policy: "shop", xff: "198.18.0.1", headers: html})
	assert.Equal(t, 403, status)
	m := regexp.MustCompile(`^<h1>Access denied</h1><p>198\.18\.0\.1 ([0-9a-f]{16})</p>$`).
		FindStringSubmatch(body)
	require.NotNil(t, m, body)
	assert.Contains(t, p.out.String(), `"ref":"`+m[1]+`"`, "the log line has the reference")

	_, body = e.verifyWith(http.DefaultClient,
		fwd{policy: "admin", xff: "198.18.0.1", headers: withID})
	assert.Equal(t, "<h1>Admins only</h1><p>198.18.0.1 req-42</p>", body)
	assert.Contains(t, p.out.String(), `"ref":"req-42"`)
	_, body = e.verifyWith(http.DefaultClient, fwd{policy: "shop", xff: "198.18.0.1"})
	assert.Equal(t, "Forbidden\n", body, "no page without text/html")
	status, body = e.verifyWith(http.DefaultClient,
		fwd{path: "/denied/admin", xff: "198.18.0.1", headers: withID})
	assert.Equal(t, 403, status)
	assert.Equal(t, "<h1>Admins only</h1><p>198.18.0.1 req-42</p>", body)

	e.write("pages/denied.html", "<h1>v2 {{.Data.title}}</h1>")
	page := func() string {
		_, body := e.verifyWith(http.DefaultClient,
			fwd{policy: "shop", xff: "198.18.0.1", headers: html})
		return body
	}
	require.Eventually(t, func() bool { return page() == "<h1>v2 Access denied</h1>" },
		waitFor, tick, "the changed template is applied")
	failures := e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`)
	e.write("pages/denied.html", "<h1>{{.Data.nope}}</h1>")
	require.Eventually(t, func() bool {
		return e.metric(`gatekeeper_reloads_total{result="failure",trigger="config"}`) >
			failures
	}, waitFor, tick)
	assert.Equal(t, "<h1>v2 Access denied</h1>", page(), "a broken template keeps the page")
	assert.True(t, strings.Contains(p.out.String(), `map has no entry for key \"nope\"`),
		"the reload error names the problem")
}
