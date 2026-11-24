# Gatekeeper

Gatekeeper is a **forward-auth decision service**. Your reverse proxy (Traefik, nginx,
Caddy) asks it for every request whether the request may pass; gatekeeper answers allow
or deny from the client IP, IP lists, GeoIP (country, region, city, ASN), host, path,
method and headers.

- **First-match rules, deny by default:** a request selects one route by host and path;
  the route's rules are checked top to bottom and the first match decides. Nothing
  matched, no route, anything unclear: deny.
- **Fast:** a decision takes 40–65 ns without allocation (100 routes, a 1 M-entry list);
  the service answers about 365 000 requests/s on 4 CPU cores, with a median response
  time of 14 µs at 90 000 requests/s ([benchmarks](docs/benchmarks/README.md)).
- **Hot reload:** the configuration, its source files, list files and GeoIP databases are
  watched; a change applies completely or not at all.
- **IP lists** from files and HTTPS URLs (refreshed, cached on disk), stored in
  [bart](https://github.com/gaissmai/bart) tables.
- **GeoIP** from MaxMind DB files (MaxMind GeoLite2/GeoIP2, DB-IP Lite), loaded into bart
  tables; nothing is bundled or downloaded.
- **Fail closed:** an untrusted peer, a missing header, a broken list or configuration
  never opens the gate; a failed reload keeps the last good state.
- **Prometheus metrics**, structured JSON logs with optional IP truncation, log rotation.

## Quick start

```bash
mkdir -p config/policies && cp example/config.yaml config/ && cp example/policies/* config/policies/
# edit config/config.yaml (trusted_proxies, geoip) and config/policies/*.yaml
docker compose up -d                    # docker-compose.yaml in this repository
docker compose exec gatekeeper gatekeeper validate
```

Or build it: `make build && ./gatekeeper serve --config config/config.yaml`.

## How rules work

```yaml
policies:                          # reusable rule blocks
  baseline:
    - name: blocklist
      deny: { list: blocklist }
    - deny: { not: { country: [DE, AT, CH] } }

routes:
  - name: admin
    host: admin.example.com
    path: /admin                   # /admin and /admin/…, not /administrator
    rules:
      - allow: { list: admins }    # admins get in, even if they are on the blocklist
      - use: baseline              # the policy's rules, inserted here
      # nothing matched → deny
  - name: default
    host: "*"
    rules:
      - use: baseline
      - allow: always
```

**Route selection:** the exact host, then the longest wildcard (`*.example.com`: any
subdomain, not `example.com` itself), then `*`; within that host the longest path prefix.
No route matches → deny. `/verify/<route>` uses a route by name instead.

**Rules:** `allow: <condition>`, `deny: <condition>` or `use: <policy>`, optionally with a
`name` (shown in logs and metrics). The first rule whose condition matches decides; there
is no precedence, the order is the policy.

**Conditions:** `always`, or a map whose keys must all match (AND); a list of values
matches if any value matches (OR).

| Matcher | Example | Notes |
|---|---|---|
| `list` | `list: [admins, office]` | client IP in a named list |
| `cidr` | `cidr: [10.0.0.0/8, 2001:db8::/32]` | inline ranges |
| `country` | `country: [DE, AT]` | ISO 3166-1; needs `geoip.country` or `geoip.city` |
| `region` | `region: [DE-BY]` | ISO 3166-2; needs `geoip.city` |
| `city` | `city: [Munich]` | English name, case-insensitive; needs `geoip.city` |
| `asn` | `asn: [3320]` | needs `geoip.asn` |
| `method` | `method: [GET, HEAD]` | |
| `path` | `path: [/api/public]` | prefix on segment boundaries |
| `path_exact` | `path_exact: [/login]` | |
| `path_regex` | `path_regex: ['^/u/\d+$']` | RE2 |
| `header` | `header: { X-Api-Key: { equals: ["${API_KEY}"] } }` | `present`, `absent`, `equals` (constant time), `prefix`, `regex` |
| `all` / `any` / `not` | `not: { country: [DE] }` | combine conditions |

An IP without GeoIP data matches no `country`, `region`, `city` or `asn`.

The complete reference with every option is [`example/config.yaml`](example/config.yaml)
and [`example/policies/`](example/policies/).

## Configuration

One main file (`--config`, `GATEKEEPER_CONFIG`, default `/etc/gatekeeper/config.yaml`)
with the server settings, plus `sources`: files or directories with `lists`, `policies`
and `routes` (they may also be in the main file). Names must be unique across all files.

- **Strict:** unknown keys, wrong types, unknown list or policy names, `use` cycles and
  two routes for the same host and path are errors, reported with file, field path and
  line, all at once.
- **`${VAR}`** and `${VAR:-default}` are expanded from the environment, e.g. for tokens.
- **Hot reload:** everything except `server`, `admin` and the log output is applied at
  runtime. A changed restart-only setting is logged and exported as
  `gatekeeper_restart_required`.
- **`trusted_proxies` is required.** Only these peers may call `/verify`; the client IP is
  the rightmost address of `X-Forwarded-For` that is not a trusted proxy, so addresses a
  client sends itself are ignored. A header with trusted proxies only is denied: the proxy
  did not name the client. List the proxies themselves (single addresses or a network
  that only proxies use), not whole ranges such as `172.16.0.0/12`: any client inside a
  trusted range can put an address of its choice in front of its own.

## Reverse proxy setup

Gatekeeper reads the original request from `X-Forwarded-For`, `X-Forwarded-Host`,
`X-Forwarded-Uri` and `X-Forwarded-Method` (configurable under `request`). Put the proxy's
address into `trusted_proxies`.

**The last proxy must write host, URI and method itself.** Gatekeeper cannot tell whether
the proxy set these headers or passed on what the client sent. The configurations below
are safe when the proxy is the edge. Behind a CDN or load balancer, see
[Behind a CDN or load balancer](#behind-a-cdn-or-load-balancer).

**Put gatekeeper in front of every route of a host.** A router or location without
forward auth next to a protected one is a way in: Traefik matches the raw path, so
`/static/..%2fadmin` reaches `/admin` on a backend that decodes `%2f`. Attach the
middleware to the entrypoint and express public paths as gatekeeper rules
(`allow: {path: [/static]}`), where the path is normalised first.

### Traefik (`forwardAuth`)

```yaml
http:
  middlewares:
    gatekeeper:
      forwardAuth:
        address: http://gatekeeper:8080/verify     # or /verify/<route> per router
        trustForwardHeader: false
  routers:
    app:
      rule: Host(`app.example.com`)
      service: app
```

```yaml
# static configuration: every router of the entrypoint goes through gatekeeper
entryPoints:
  websecure:
    address: ":443"
    http:
      middlewares: [gatekeeper@file]
```

### nginx (`auth_request`)

```nginx
upstream gatekeeper {
    server    gatekeeper:8080;
    keepalive 64;                    # reuse connections: one auth request per request
}

location = /_gatekeeper {
    internal;
    proxy_pass              http://gatekeeper/verify;
    proxy_http_version      1.1;
    proxy_set_header        Connection "";
    proxy_pass_request_body off;
    proxy_set_header        Content-Length "";
    proxy_set_header        X-Forwarded-For    $remote_addr;   # nginx is the edge
    proxy_set_header        X-Forwarded-Host   $host;
    proxy_set_header        X-Forwarded-Uri    $request_uri;
    proxy_set_header        X-Forwarded-Method $request_method;
}

location / {
    auth_request /_gatekeeper;
    proxy_set_header Host $host;      # same host the auth request carried (see below)
    proxy_pass   http://app;
}
```

**Send the backend the same host gatekeeper saw.** For a request with an absolute-form
target (`GET http://a/… HTTP/1.1`) nginx puts the request-line host in `$host` and leaves
the client's `Host` header in `$http_host`. Use `$host` both as `X-Forwarded-Host` and as
the backend `Host`; `proxy_set_header Host $http_host` would let gatekeeper decide for one
host while the backend serves another. Traefik and Caddy use the request-line host for
both and need nothing here.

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
app.example.com {
    forward_auth gatekeeper:8080 {
        uri /verify
    }
    reverse_proxy app:80
}
```

Caddy directives such as `handle_path`, `rewrite`, `uri` and `method` run **before**
`forward_auth`, so gatekeeper sees the already-rewritten request, not the one the client
sent (Traefik's `stripPrefix` ahead of the middleware does the same). Write rules against
the rewritten path, or keep `forward_auth` ahead of any rewrite, so the path gatekeeper
decides is the path the backend serves.

### Behind a CDN or load balancer

When the reverse proxy trusts the forwarded headers of an upstream (Traefik
`forwardedHeaders.trustedIPs`, Caddy `trusted_proxies`), the client's own
`X-Forwarded-Host`, `-Uri` and `-Method` arrive at the proxy as if the upstream had set
them, and a client could choose what gatekeeper decides. Overwrite them on the last proxy:

```yaml
# Traefik: remove the client's values; forwardAuth then sets the real ones.
# trustForwardHeader: true passes the X-Forwarded-For of the trusted upstream.
http:
  middlewares:
    strip-forwarded:
      headers:
        customRequestHeaders:
          X-Forwarded-Host: ""
          X-Forwarded-Uri: ""
          X-Forwarded-Method: ""
    gatekeeper:
      forwardAuth:
        address: http://gatekeeper:8080/verify
        trustForwardHeader: true
# entryPoints.<name>.http.middlewares: [strip-forwarded@file, gatekeeper@file]
```

```caddyfile
forward_auth gatekeeper:8080 {
    uri /verify
    header_up X-Forwarded-Host {host}   # URI and method are always set by Caddy
}
```

With nginx, the `proxy_set_header` lines above already overwrite all four headers. Let
the realip module take the client from the CDN (`set_real_ip_from <CDN ranges>;
real_ip_header X-Forwarded-For; real_ip_recursive on;`), and `$remote_addr` stays the
right value for `X-Forwarded-For`.

Add the proxy (not the CDN) to `trusted_proxies` and make the proxy trust the CDN. If the
proxy passes only the CDN's address (Traefik with `trustForwardHeader: false`), every
request is denied with `bad_request`: gatekeeper never decides as if a proxy were the
client.

Under high load (thousands of requests per second) Traefik's `forwardAuth` keeps only two
idle connections to gatekeeper and opens a new one for most auth requests; nginx does the
same after a deny. Allow the proxy to reuse `TIME_WAIT` ports, or it can run out of local
ports: `sysctls: { net.ipv4.tcp_tw_reuse: 1 }` on its container (as in
[`test/proxy/compose.yaml`](test/proxy/compose.yaml), measured in
[docs/benchmarks](docs/benchmarks/README.md)).

## Performance

Every number, chart and the raw data are in [docs/benchmarks](docs/benchmarks/README.md):
micro-benchmarks, throughput and response times over HTTP (open and closed loop), CPU
and memory per request, decision log cost, reloads under load, the `GOGC` setting, and
nginx, Traefik and Caddy with and without gatekeeper. `scripts/bench.sh` reproduces all
of it on your machine (Go and Linux; Docker for the proxy part).

For the lowest tail latency at high request rates, run gatekeeper with a larger `GOGC`
(e.g. `GOGC=400`): at 275 000 requests/s it cut the p99 from 8.5 ms to 2.4 ms in
exchange for about 75 MiB more heap.

## Endpoints

Public listener (`server.listen`, default `:8080`):

| Endpoint | |
|---|---|
| `/verify` | decision for the forwarded request: `allow_status` (200) or `deny_status` (403, body `Forbidden`) |
| `/verify/<route>` | the same with the named route, no host/path selection |
| `GET /health` | 200, or 503 while shutting down |

Admin listener (`admin.listen`, default `127.0.0.1:9090`; with `admin.token` every endpoint
except `/health` needs `Authorization: Bearer <token>`; without a token it answers only
requests to an IP address, `localhost` or a name without dots such as `gatekeeper:9090`):

| Endpoint | |
|---|---|
| `GET /health` | as above |
| `GET /metrics` | Prometheus metrics |
| `POST /check` | `{"ip": "192.0.2.1", "host": "app.example.com", "path": "/x"}` → decision, route, rule and GeoIP data |
| `GET /debug/state` | routes and rules, lists with sizes and source status, GeoIP databases, last reload |
| `POST /reload` | reload now (and refetch remote lists) |

## Metrics

Requests by endpoint, decision, reason (`rule`, `default_deny`, `no_route`,
`unknown_route`, `untrusted_peer`, `bad_request`, `internal_error`) and IP version; per
route, per rule and per client country; handler latency; uptime and build info; lists
with IPv4/IPv6 prefixes and the status of every source; GeoIP networks and database build
dates (alert on stale files); reload results and pending restarts. The full list is in
[AGENTS.md](AGENTS.md#metrics).

## Command line

```bash
gatekeeper serve                         # run (SIGINT/SIGTERM: graceful stop within 15 s)
gatekeeper validate                      # check the config, print routes and lists
gatekeeper check --ip 192.0.2.1 --host app.example.com --path /admin   # exit 0 allow, 2 deny
gatekeeper healthcheck                   # used by the image's HEALTHCHECK
gatekeeper version
```

## Security notes

- Keep the admin listener on loopback or a private network, or set `admin.token`
  (gatekeeper warns at startup otherwise). Without a token, the admin endpoints refuse
  host names with dots (DNS rebinding from a browser): scrape by IP or container name,
  or set a token. Cross-origin browser POSTs are always refused.
- Remote lists must use `https://`; certificates are always verified.
- Paths are normalised once (query, percent-decoding, interior `//`, `;params`); paths a
  backend could read differently (`.`/`..` segments, a **leading `//`** or `/%2f…`
  network-path reference, segments ending in a dot or a space, a raw `#`, backslashes,
  double encoding, invalid UTF-8, control characters) and repeated host, URI or method
  headers are denied, as are hosts with an empty label (`.example.com`). For
  case-insensitive backends set `request.lowercase_paths: true`; rule paths must then be
  lowercase.
- Configuration fails closed: a key written with no value (`list:` with its entries
  commented out, a bare `host:`) is an error, not a silently dropped matcher; a `${VAR}`
  that holds `null` stays the string, it does not blank `admin.token`. A list file that
  had entries and now reads empty keeps its last good entries (replace a list file by
  writing a new file and renaming it over the old one).
- A `header` matcher may not name the host or a hop-by-hop/`Upgrade` header: the proxy
  does not forward those on the auth request, so such a rule would be dead.
- GeoIP locates a client reaching an IPv6 service over 6to4 or NAT64 by its embedded IPv4
  address. An address the database has no data for still matches no `country`/`asn`, so a
  `deny: {country: […]}` allow-list does not cover unknown addresses; prefer
  `deny: {not: {country: […]}}` to deny what you cannot place.
- Protect a host as a whole: a route for `admin.example.com` + `/admin` next to a
  permissive `*.example.com` lets every other spelling of the path (`/Admin`, Unicode
  look-alikes) through to the permissive route. Give the protected host its own route
  for `/` and allow its public paths explicitly.
- Header matchers treat `X-Api-Key` and `X_Api_Key` as one header (CGI, PHP and WSGI
  backends do). A deny on the presence of a client header is still only as strong as
  the client's cooperation: prefer allowing on a secret.
- IP lists, `cidr` and `trusted_proxies` refuse ranges with host bits set
  (`10.1.2.3/8`): a typo or a truncated line must not widen a list. A cached copy of a
  remote list without entries is not used.
- A redirect of a remote list to another host gets none of the source's `headers`.
- Deny responses contain no route or rule names; use `/check` or the logs to debug.
- `log.ip: truncate` stores only the /24 (IPv4) or /48 (IPv6) network of a client.

## Development

The rules for code, tests, tooling and the Git workflow are in [AGENTS.md](AGENTS.md).
`make check` runs every check CI runs; `make e2e` and `make e2e-proxy` test the binary
from the outside, directly and behind nginx, Traefik and Caddy.

## License

[MIT](LICENSE)
