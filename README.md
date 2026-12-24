# Gatekeeper

Gatekeeper is a **forward-auth decision service**. Your reverse proxy (Traefik, nginx,
Caddy) asks it for every request whether the request may pass; gatekeeper answers allow
or deny from the client IP, IP lists, GeoIP (continent, country, region, city, ASN and
AS organisation), headers and the time of day.

- **The proxy names the policy:** every protected location or router calls
  `/verify/<policy>`. Which host and path use which policy is the proxy's configuration;
  nothing the client sends selects the rules.
- **First-match rules, deny by default:** the policy's rules are checked top to bottom and
  the first match decides. Nothing matched, an unknown policy, anything unclear: deny.
- **Fast:** a decision takes 30–140 ns without allocation (100 policies, a 1 M-entry list);
  the service answers about 250 000 requests/s on 2 CPU cores, with a median response
  time of about 0.1 ms at 62 000 requests/s ([benchmarks](docs/benchmarks/README.md)).
- **Hot reload:** the configuration, its source files, list files and GeoIP databases are
  watched; a change applies completely or not at all.
- **IP lists** from files and HTTPS URLs (refreshed, cached on disk), stored in
  [bart](https://github.com/gaissmai/bart) tables.
- **GeoIP** from MaxMind DB files (MaxMind GeoLite2/GeoIP2, DB-IP Lite), loaded into
  compact range tables; nothing is bundled or downloaded.
- **Fail closed:** an untrusted peer, a missing header, a broken list or configuration
  never opens the gate; a failed reload keeps the last good state.
- **Programs without forward auth** (an application's login, a mail, game or VPN
  server) ask `POST /decide/<policy>` with a client token; only the token's SHA-256 is
  in the configuration.
- **Deny page:** an optional HTML page (Go template) for browsers, per policy if needed,
  showing the client IP, the time and a reference that is also in the decision log.
- **Prometheus metrics**, structured JSON logs with optional IP truncation, log rotation.

## Quick start

Releases provide the image `ghcr.io/dombyte/gatekeeper` (`linux/amd64`, `arm64`, `arm/v7`)
and archives for Linux and macOS.

```bash
mkdir -p config && cp -r example/. config/
# edit config/config.yaml (trusted_proxies, geoip, deny page), config/policies/*.yaml
docker compose -f config/docker-compose.yaml up -d
docker compose -f config/docker-compose.yaml exec gatekeeper gatekeeper validate
```

Or build it: `make build && ./gatekeeper serve --config config/config.yaml`.

## How rules work

```yaml
policies:
  baseline:                        # a building block, used below
    - name: blocklist
      deny: { list: blocklist }
    - deny: { not: { country: [DE, AT, CH] } }
  admin:                           # the proxy calls /verify/admin
    - allow: { list: admins }      # admins get in, even if they are on the blocklist
    - use: baseline                # baseline's rules, inserted here
    # nothing matched → deny
  shop:                            # /verify/shop
    - use: baseline
    - allow: always
  deny-all:                        # the proxy's catch-all
    - deny: always
```

**Policies:** a policy is a named list of rules. The reverse proxy names it in the URL of
the auth request, `/verify/<policy>`, one policy per location or router. Every policy can
be called; `use` inserts the rules of one policy into another, so small policies are
building blocks (`baseline` above, called on its own, only denies). The rules of a
policy are not callable (`/verify/baseline/blocklist` is 404), and a name that is not
defined is denied (`unknown_policy`). Give the proxy a catch-all that calls a deny
policy, so a host or path without its own auth request is not left open (examples
below).

**Rules:** `allow: <condition>`, `deny: <condition>` or `use: <policy>`, optionally with a
`name` (shown in logs and metrics). The first rule whose condition matches decides; there
is no precedence, the order is the policy.

**Conditions:** `always`, or a map whose keys must all match (AND); a list of values
matches if any value matches (OR).

| Matcher | Example | Notes |
|---|---|---|
| `list` | `list: [admins, office]` | client IP in a named list |
| `cidr` | `cidr: [10.0.0.0/8, 2001:db8::/32]` | inline ranges |
| `continent` | `continent: [EU]` | `AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`; needs `geoip.country` or `geoip.city` |
| `country` | `country: [DE, AT]` | ISO 3166-1; needs `geoip.country` or `geoip.city` |
| `region` | `region: [DE-BY]` | ISO 3166-2; needs `geoip.city` |
| `city` | `city: [Munich]` | English name, case-insensitive; needs `geoip.city` |
| `asn` | `asn: [3320]` | needs `geoip.asn` |
| `asn_org` | `asn_org: ["Example Hosting GmbH"]` | AS organisation, whole name, case-insensitive; needs `geoip.asn` |
| `header` | `header: { X-Api-Key: { equals: ["${API_KEY}"] } }` | `present`, `absent`, `equals` (constant time), `prefix`, `suffix`, `contains`, `regex` |
| `time` | `time: { zone: Europe/Berlin, weekdays: [mon-fri], hours: ["08:00-18:00"] }` | time of the decision; see below |
| `all` / `any` / `not` | `not: { country: [DE] }` | combine conditions |

An IP without GeoIP data matches no `continent`, `country`, `region`, `city`, `asn` or
`asn_org`. `city` and `asn_org` names are resolved when the policy is loaded; a name the
database does not know is logged as a warning and matches nothing (`gatekeeper check`
and `/check` print the names the database has for an IP). Header values are compared
case-sensitively.

`time` matches the time of the decision in `zone` (an IANA name, default UTC):
`weekdays` are days or ranges (`mon`, `mon-fri`, `fri-mon`), `hours` are ranges
`HH:MM-HH:MM` with the end excluded, and a range like `22:00-06:00` runs over midnight.
Weekday and hours are checked independently: weekdays `[fri]` with hours
`[22:00-06:00]` matches Friday 23:00, not Saturday 02:00. Daylight saving time follows
the zone. `/check` and `gatekeeper check --time` decide at a given time.

There are no matchers on the host, path or method of the original request: the proxy
decides those by which policy it calls (and restricts methods itself, e.g. nginx
`limit_except`).

The complete reference with every option is [`example/config.yaml`](example/config.yaml)
and [`example/policies/`](example/policies/).

## Configuration

One main file (`--config`, `GATEKEEPER_CONFIG`, default `/etc/gatekeeper/config.yaml`)
with the server settings, plus `sources`: files or directories with `lists` and
`policies` (they may also be in the main file). Names must be unique across all files.

- **Strict:** unknown keys, wrong types, unknown list or policy names, `use` cycles and
  duplicate names are errors, reported with file, field path and line, all at once.
- **`${VAR}`** and `${VAR:-default}` are expanded from the environment, e.g. for tokens.
- **Hot reload:** everything except `server`, `admin` and the log output is applied at
  runtime. A changed restart-only setting is logged and exported as
  `gatekeeper_restart_required`.
- **`trusted_proxies` is required.** Only these peers may call `/verify/<policy>`; the client IP is
  the rightmost address of `X-Forwarded-For` that is not a trusted proxy, so addresses a
  client sends itself are ignored. A header with trusted proxies only is denied: the proxy
  did not name the client. List the proxies themselves (single addresses or a network
  that only proxies use), not whole ranges such as `172.16.0.0/12`: any client inside a
  trusted range can put an address of its choice in front of its own.

### Deny page

Without a page, a deny answers `Forbidden` as plain text. With `response.deny_page`,
clients that accept `text/html` (browsers) get an HTML page rendered from an
[html/template](https://pkg.go.dev/html/template) file; API clients and tools keep the
plain body.

```yaml
request:
  id_header: X-Request-Id          # optional: the proxy's request ID as the reference
response:
  deny_page:
    template: pages/denied.html    # relative to this file; watched like the config
    data: {title: Access denied, contact: it-support@example.com}
    policies:                      # optional: other template and/or data per policy
      shop: {data: {title: Not available in your region}}
```

- **The template sees** `.Data` (your values; a key the data does not have is an error),
  `.Status` and `.StatusText` (403 Forbidden), and the request's `.ClientIP`, `.Time`
  (RFC 3339, UTC) and `.Ref`. The page is rendered when the configuration loads, so a
  deny writes it without extra cost (no allocation); the three request values are
  filled in then and can only be printed, not compared or piped into functions.
- **Nothing about the policy or rule** is available to the template: the page must not
  tell a client how to get past the gate.
- **Reference:** the value of `request.id_header` when the request has one of 1–64
  letters, digits, `.`, `_` or `-` (nginx `$request_id`, Caddy `{http.request.uuid}`),
  else a random 16-digit hex number. The decision log line has the same value as `ref`.
  Set `id_header` only when every proxy sets that header itself; otherwise a client
  chooses its own reference (Traefik: remove the client's header, below).
- **Hot reload:** a changed template applies like a changed configuration; one that
  does not render (syntax error, unknown key) fails the reload and the old page stays.
  `gatekeeper validate` renders every page.
- **Self-contained:** the page is served on the protected host, where every other
  resource is denied as well. Put CSS inline and images in `data:` URLs; the page's
  `Content-Security-Policy` allows nothing else and runs no scripts. Template:
  [`example/pages/denied.html`](example/pages/denied.html).

## Reverse proxy setup

The proxy calls `/verify/<policy>` and sends the client address in `X-Forwarded-For`
(configurable as `request.client_ip_header`); the other headers of the original request
are copied along for `header` matchers. Put the proxy's address into `trusted_proxies`.

**Every location or router names its policy, and a catch-all denies the rest.** A
location or router without forward auth is not protected at all, so make the fail-closed
default part of the proxy configuration: nginx inherits a server-level `auth_request`,
Traefik and Caddy get a lowest-priority catch-all.

**The path the proxy routes by must be the path the backend serves.** Gatekeeper no
longer sees the path; the proxy's location matching decides which policy applies. nginx
and Caddy decode and clean the path before matching. Traefik matches the decoded path but
leaves an encoded slash inside one segment, so `/app/x/..%2fadmin` matches the `/app/`
router while a backend that decodes `%2f` serves `/app/admin`: refuse encoded slashes and
backslashes on the entrypoint (below). Rewrites (`stripPrefix`, `handle_path`) change
what the backend receives, not which policy was asked.

### Traefik (`forwardAuth`)

```yaml
# dynamic configuration: one middleware per route, one catch-all router
http:
  middlewares:
    gk-app:
      forwardAuth:
        address: http://gatekeeper:8080/verify/app
        trustForwardHeader: false
    gk-admin:
      forwardAuth:
        address: http://gatekeeper:8080/verify/admin
    gk-deny-all:
      forwardAuth:
        address: http://gatekeeper:8080/verify/deny-all
  routers:
    app:
      rule: Host(`app.example.com`)
      middlewares: [gk-app]
      service: app
    admin:
      rule: Host(`app.example.com`) && PathPrefix(`/admin/`)
      middlewares: [gk-admin]
      service: app
    catch-all:                   # every host and path without a router of its own
      rule: PathPrefix(`/`)
      priority: 1
      middlewares: [gk-deny-all]
      service: noop@internal
```

```yaml
# static configuration
entryPoints:
  websecure:
    address: ":443"
    http:
      encodedCharacters:         # the router's path must be the backend's path
        allowEncodedSlash: false
        allowEncodedBackSlash: false
```

`authRequestHeaders` limits which headers of the original request reach gatekeeper
(e.g. `[X-Forwarded-For, X-Api-Key]`, keeping cookies and `Authorization` away; add
`Accept` for the deny page).

Traefik passes gatekeeper's deny response, including the deny page, to the client. It
sets no request ID: with `request.id_header`, remove the client's header in front of
gatekeeper so that gatekeeper generates the reference:

```yaml
    no-client-id:
      headers:
        customRequestHeaders: {X-Request-Id: ""}   # "" removes the header
# routers: middlewares: [no-client-id, gk-app]
```

### nginx (`auth_request`)

```nginx
upstream gatekeeper {
    server    gatekeeper:8080;
    keepalive 64;                    # reuse connections: one auth request per request
}

server {
    server_name app.example.com;
    auth_request /_gk/deny-all;      # inherited by every location without its own

    location / {
        auth_request /_gk/app;
        proxy_set_header Host $host;
        proxy_pass   http://app;
    }
    location /admin/ {
        auth_request /_gk/admin;
        proxy_set_header Host $host;
        proxy_pass   http://app;
    }

    # /_gk/<policy> → /verify/<policy>; only the listed names, never from a client
    location ~ ^/_gk/(app|admin|deny-all)$ {
        internal;
        auth_request            off;
        proxy_pass              http://gatekeeper/verify/$1;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_pass_request_body off;
        proxy_set_header        Content-Length "";
        proxy_set_header        X-Forwarded-For $remote_addr;   # nginx is the edge
    }
}
# and a default_server with auth_request /_gk/deny-all for every other host
```

**Deny page:** `auth_request` uses only the status of gatekeeper's answer and drops its
body. With `response.deny_page`, let nginx fetch the page from `/denied/<policy>` (it
answers the deny status with the page and decides nothing) and pass `$request_id`
on both requests, so the reference on the page is the one in the decision log:

```nginx
server {
    auth_request /_gk/deny-all;
    error_page   403 = /_gk_denied/deny-all;     # next to every auth_request
    location /admin/ {
        auth_request /_gk/admin;
        error_page   403 = /_gk_denied/admin;
        proxy_pass   http://app;
    }
    location ~ ^/_gk/(app|admin|deny-all)$ {
        # … as above, plus:
        proxy_set_header X-Request-Id $request_id;
    }
    location ~ ^/_gk_denied/(app|admin|deny-all)$ {
        internal;
        auth_request            off;
        proxy_pass              http://gatekeeper/denied/$1;
        proxy_http_version      1.1;
        proxy_set_header        Connection "";
        proxy_pass_request_body off;
        proxy_set_header        Content-Length "";
        proxy_set_header        X-Forwarded-For $remote_addr;
        proxy_set_header        X-Request-Id $request_id;
    }
}
```

A 403 of the backend itself is not replaced (nginx intercepts it only with
`proxy_intercept_errors on`).

**WebSocket and other upgrades are authorised once.** After an HTTP `Upgrade` the proxy
tunnels bytes and gatekeeper is not asked again, so the first (allowed) request decides
the whole connection. Forward only the upgrade you mean to allow — do not pass arbitrary
`Upgrade` values. With nginx, map it instead of forwarding `$http_upgrade` as is:

```nginx
map $http_upgrade $ws_upgrade    { ~*^websocket$ websocket; default ""; }
map $http_upgrade $ws_connection { ~*^websocket$ upgrade;   default ""; }
# in location / that needs WebSocket:
proxy_set_header Upgrade    $ws_upgrade;
proxy_set_header Connection $ws_connection;
```

Passing `Upgrade: $http_upgrade` unfiltered lets a client send `Upgrade: h2c` and, with an
h2c-capable backend, open an unchecked HTTP/2 connection past the gate. A `header`
matcher cannot stop it: the proxy does not forward `Upgrade` on the auth request.

### Caddy (`forward_auth`)

```caddyfile
(gatekeeper) {
    forward_auth gatekeeper:8080 {
        uri /verify/{args[0]}
        header_up X-Request-Id {http.request.uuid}   # for request.id_header
    }
}

app.example.com {
    handle /admin/* {
        import gatekeeper admin
        reverse_proxy app:80
    }
    handle {
        import gatekeeper app
        reverse_proxy app:80
    }
}
```

Caddy sorts `handle` blocks by path specificity; a final `handle` without a matcher is
the catch-all of the site. It passes gatekeeper's deny response, including the deny
page, to the client.

### Behind a CDN or load balancer

Only `X-Forwarded-For` matters to gatekeeper, and it is read from the right: let the
proxy trust the CDN (Traefik `forwardedHeaders.trustedIPs` with
`trustForwardHeader: true`, Caddy `trusted_proxies`, nginx `set_real_ip_from <CDN
ranges>; real_ip_header X-Forwarded-For; real_ip_recursive on;` with `$remote_addr`).
Forwarded host, URI or method headers a client sends select nothing.

Add the proxy (not the CDN) to `trusted_proxies`. If the proxy passes only the CDN's
address (Traefik with `trustForwardHeader: false`), every request is denied with
`bad_request`: gatekeeper never decides as if a proxy were the client.

Under high load (thousands of requests per second) Traefik's `forwardAuth` keeps only two
idle connections to gatekeeper and opens a new one for most auth requests; nginx does the
same after a deny. Allow the proxy to reuse `TIME_WAIT` ports, or it can run out of local
ports: `sysctls: { net.ipv4.tcp_tw_reuse: 1 }` on its container (as in
[`test/proxy/compose.yaml`](test/proxy/compose.yaml), measured in
[docs/e2e-proxy](docs/e2e-proxy/README.md)).

## Programs without forward auth

A program that is not behind a reverse proxy can ask for a decision itself. It names the
client's address in the body and authenticates with its own token:

```bash
gatekeeper token          # prints a new token and its SHA-256
```

```yaml
# a source file, e.g. policies/clients.yaml (see example/policies/clients.yaml)
clients:
  shop-backend:
    token: 3f0c…          # SHA-256 of the token, never the token: a leaked config gives no access
    policies: [shop]      # the policies this client may ask for (required)
```

```
POST /decide/shop                         public listener (server.listen)
Authorization: Bearer <token>
{"ip": "203.0.113.7", "headers": {"User-Agent": "…"}}      headers optional

200 {"allowed":true,"ref":"9c1f04d2a7b3e815"}
403 {"allowed":false,"ref":"9c1f04d2a7b3e815"}
401 (no body)                             missing or unknown token
```

The policy decides exactly as on `/verify`, without the `trusted_proxies` check: the
token identifies the caller. Treat everything but `allow_status` as a deny (with
`allow_status: 204` an allow has no body, as HTTP allows none): a broken
body, an address that does not parse and a policy the client may not ask for are
answered with `deny_status`. The answer names no policy or rule; `ref` is in the
decision log line (with `client`), or the caller's request ID when it sends
`request.id_header`. Clients can be added, removed or rotated at runtime: a changed
file is applied by the hot reload.

## Performance

Two reports with charts and raw data:

- [docs/benchmarks](docs/benchmarks/README.md), gatekeeper itself (`make bench`; Go and
  Linux): micro-benchmarks, throughput and response times over HTTP (open and closed loop),
  CPU and memory per request, decision log cost, reloads under load and the `GOGC` setting.
- [docs/e2e-proxy](docs/e2e-proxy/README.md), behind nginx, Traefik and Caddy, with and
  without gatekeeper (`make e2e-proxy`; needs Docker).

For the lowest tail latency at high request rates, run gatekeeper with a larger `GOGC`
(e.g. `GOGC=400`): at 124 000 requests/s on 2 cores it cut the p99 from 3.3 ms to 1.1 ms,
for a heap of about 320 MiB instead of 100 MiB. Close to the throughput limit it did not
lower the p99.

## Endpoints

Public listener (`server.listen`, default `:8080`):

| Endpoint | |
|---|---|
| `/verify/<policy>` | decision by the named policy (any method): `allow_status` (200) or `deny_status` (403, body `Forbidden`, or the deny page for `Accept: text/html`); `/verify` without a name is 404 |
| `/denied/<policy>` | the deny page of the policy with `deny_status`, no decision (for nginx's `error_page`) |
| `POST /decide/<policy>` | decision for a program with a client token ([Programs without forward auth](#programs-without-forward-auth)) |
| `GET /health` | 200, or 503 while shutting down |

Admin listener (`admin.listen`, default `127.0.0.1:9090`; with `admin.token` every endpoint
except `/health` needs `Authorization: Bearer <token>`; without a token it answers only
requests to an IP address, `localhost` or a name without dots such as `gatekeeper:9090`):

| Endpoint | |
|---|---|
| `GET /health` | as above |
| `GET /metrics` | Prometheus metrics |
| `POST /check` | `{"policy": "admin", "ip": "192.0.2.1", "headers": {"X-Api-Key": "…"}, "time": "2026-11-16T09:00:00+01:00"}` (`headers` and `time` optional, default now) → decision, policy, rule and GeoIP data |
| `GET /debug/state` | policies and their rules, lists with sizes and source status, GeoIP databases, last reload |
| `POST /reload` | reload now (and refetch remote lists) |

## Metrics

`GET /metrics` on the admin listener, with the Go and process collectors.

| Metric | Labels | Meaning |
|---|---|---|
| `gatekeeper_build_info` | `version`, `commit`, `go_version` | always 1 |
| `gatekeeper_start_time_seconds` | | process start (Unix time) |
| `gatekeeper_uptime_seconds` | | seconds since start |
| `gatekeeper_requests_total` | `endpoint`, `decision`, `reason`, `ip_version` | decisions; `endpoint` `verify` or `decide`, `ip_version` 4, 6 or `none` |
| `gatekeeper_requests_by_country_total` | `country`, `decision` | only with a country source; `unknown` without data |
| `gatekeeper_policy_requests_total` | `policy`, `decision` | decisions per policy |
| `gatekeeper_rule_matches_total` | `policy`, `rule`, `action` | which rule decided |
| `gatekeeper_request_duration_seconds` | `endpoint` | histogram, handler time |
| `gatekeeper_policies`, `gatekeeper_rules` | | current config (rules after `use`) |
| `gatekeeper_lists` | | number of lists |
| `gatekeeper_list_entries` | `list`, `family` | prefixes per list, `ipv4`/`ipv6` |
| `gatekeeper_list_source_up` | `list`, `source` | 1 if the last load/fetch succeeded |
| `gatekeeper_list_source_last_success_timestamp_seconds` | `list`, `source` | last success |
| `gatekeeper_list_source_errors_total` | `list`, `source` | failed loads/fetches |
| `gatekeeper_geoip_networks` | `database` | networks per database |
| `gatekeeper_geoip_build_timestamp_seconds` | `database` | database build date (alert on stale files) |
| `gatekeeper_reloads_total` | `trigger`, `result` | `config`, `list`, `geoip`, `manual` |
| `gatekeeper_last_reload_successful` | | 1/0; 0 while the configuration is rejected |
| `gatekeeper_last_reload_success_timestamp_seconds` | | last applied configuration |
| `gatekeeper_restart_required` | | 1 when restart-only settings changed |

The `reason` label and log field is `rule`, `default_deny`, `unknown_policy`,
`untrusted_peer`, `bad_request` or `internal_error`.

## Command line

```bash
gatekeeper serve                         # run (SIGINT/SIGTERM: graceful stop within 15 s)
gatekeeper validate                      # check the config, print policies and lists
gatekeeper check --policy admin --ip 192.0.2.1 [--header K=V] [--time RFC3339]
                                         # exit 0 allow, 2 deny
gatekeeper healthcheck                   # used by the image's HEALTHCHECK
gatekeeper token                         # new client token for /decide and its SHA-256
gatekeeper version
```

## Security notes

- Keep the admin listener on loopback or a private network, or set `admin.token`
  (gatekeeper warns at startup otherwise). Without a token, the admin endpoints refuse
  host names with dots (DNS rebinding from a browser): scrape by IP or container name,
  or set a token. Cross-origin browser POSTs are always refused.
- Create client tokens with `gatekeeper token` (128 random bits): a hash of a short, chosen
  token could be guessed back. Anyone with a client token can ask for decisions of any
  address for its policies, so give each program its own token and only the policies it
  needs; serve the public listener over TLS (via the proxy) when the program is not on the
  same host or network.
- Remote lists must use `https://`; certificates are always verified. A redirect to another
  host gets none of the source's `headers`.
- Put credentials of list feeds into `headers`: user info, query and key-like path segments
  are hidden in logs and metrics, but that last one is a guess. A cached list copy is only
  used with the `headers` it was fetched with, so change a key while its server is up.
- Configuration fails closed: a key written with no value (`list:` with its entries
  commented out, a bare `country:`) is an error, not a silently dropped matcher; a `${VAR}`
  that holds `null` stays the string, it does not blank `admin.token`.
- A rejected configuration edit keeps the running one, and
  `gatekeeper_last_reload_successful` stays 0 until a configuration is applied. A list
  file, template or source folder that arrives after the configuration naming it is picked
  up, and a new URL list that could not be fetched is tried again.
- A list file that had entries and now reads empty keeps its last good entries (replace a
  list file by writing a new file and renaming it over the old one). A cached copy of a
  remote list without entries is not used.
- IP lists, `cidr` and `trusted_proxies` refuse ranges with host bits set (`10.1.2.3/8`): a
  typo or a truncated line must not widen a list.
- A `header` matcher may not name the host or a hop-by-hop/`Upgrade` header: the proxy does
  not forward those on the auth request, so such a rule would be dead.
- In a `deny`, header matchers treat `X-Api-Key` and `X_Api_Key` as one header (CGI, PHP
  and WSGI backends do). An `allow` matches the written name only, so a client cannot add
  the other spelling next to a header your proxy set (`not` and `absent` are handled the
  same way: the other spelling never widens access). A deny on the presence of a client
  header is still only as strong as the client's cooperation: prefer allowing on a secret.
- A network without a `country` in the database counts as its registered country (anycast
  and some provider ranges), so `allow: {country: [DE]}` admits those too.
- GeoIP locates a client reaching an IPv6 service over 6to4 or NAT64 by its embedded IPv4
  address. An address the database has no data for still matches no `country`, `continent`,
  `asn` or `asn_org`, so a `deny: {country: […]}` does not cover unknown addresses; prefer
  `deny: {not: {country: […]}}` to deny what you cannot place.
- `log.ip: truncate` stores only the /24 (IPv4) or /48 (IPv6) network of a client.

## Development

The rules for code, tests, tooling and the Git workflow are in [AGENTS.md](AGENTS.md).
Read its "Design decisions" for why gatekeeper works the way it does.
`make check` runs the local checks. `make e2e` tests the binary from the outside, also in CI
(results in [docs/e2e](docs/e2e/README.md)); `make e2e-proxy` checks and benchmarks it
behind nginx, Traefik and Caddy and needs Docker; `make bench` benchmarks it directly.

## License

[MIT](LICENSE)
