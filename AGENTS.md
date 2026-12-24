# Agent Documentation

This file is the complete rule set for gatekeeper: what the project does, how it is built,
and the rules every change follows (architecture, errors, logging, code style, testing,
tooling, Git workflow and review). A reader of this repository alone must be able to
follow it; there is no external document to consult.

- Keywords: **MUST** = blocker if violated, **SHOULD** = fix unless there is a written
  reason, **MAY** = allowed option.
- When code and this file disagree, fix one of them in the same change.
- Known gaps between the code and these rules are listed under "Migration backlog"
  (section 17) and fixed in dedicated `refactor/` or `fix/` branches, not inside feature
  work.

---

## 1. Project Overview

gatekeeper is a **forward-auth decision service**: a reverse proxy (Traefik `forwardAuth`,
nginx `auth_request`, Caddy `forward_auth`) asks it for every request whether the request
may pass, and gatekeeper answers allow or deny from the client IP, GeoIP data,
headers and the time of the decision.

- **Input:** one HTTP request per proxied request on `/verify/<policy>`: the proxy names
  the **policy** for the location or router the request matched, and sends the client IP
  in a forwarded header plus the headers of the original request. Programs without
  forward auth ask `POST /decide/<policy>` with a client token and name the client IP
  and headers in a JSON body.
- **Decision:** the named policy's **rules** are checked top to bottom, the first matching
  rule decides; nothing matches, or an unknown policy → deny. Host, path and method of the
  original request are never read: which host and path use which policy is the proxy's
  configuration.
- **Data:** named **IP lists** (local files and remote URLs, refreshed on a schedule,
  stored in `bart.Lite`), optional **GeoIP** databases (Country, City, ASN; MaxMind DB
  files loaded into sorted range tables).
- **Output:** status `allow_status` (200) or `deny_status` (403), for browsers optionally
  with an HTML **deny page** (`html/template`, pre-rendered), a decision log line,
  Prometheus metrics.
- **Hot reload:** the config file, its source files, deny page templates, list files and
  GeoIP files are watched; changes are applied at runtime as one atomic switch, or not at all.
- **Fail closed:** anything that cannot be decided safely is a deny; a configuration or
  list that cannot be loaded completely is never applied.
- **Runtime:** a single long-running binary (`gatekeeper serve`) with two listeners (public
  and admin), usually in a container next to the reverse proxy. Shipped as a multi-arch
  `scratch` image on ghcr.io and as release archives.
- **Performance:** every proxied request is evaluated. A decision MUST NOT allocate or take
  a lock (section 13). Measured (Ryzen 7 9700X): 30–60 ns per evaluation with 100
  policies and a 1 M-entry list, about 110 ns for the whole `/verify` handler (`go test
  -bench`); `docs/benchmarks`:
  about 250 000 requests/s over HTTP/1.1 keep-alive with the server on 2 of 8 CPUs
  (load generator on 2 others), 7.4 µs server CPU per request; throughput is bounded by
  net/http and the kernel, not by the policy, and the tail latency at high load by the
  garbage collector (net/http allocates per request).

### Quick reference

| Area | Rule |
|---|---|
| Dependencies | Injected through the constructor as interfaces declared by the consumer |
| Wiring | One composition root (`internal/app`) names concrete types (`Create*` factories) |
| Global state | Forbidden (only `Err…` sentinels and linker-set build info) |
| Required deps | Validated in the constructor (`util.RequireAll`); a missing one fails startup |
| Optional deps | None; optional *settings* via functional options |
| Errors | Wrap with `%w` and context; sentinels + custom types; never swallow |
| Panic | Never; `main` turns errors into exit codes |
| Logging | `zerolog.Logger` injected, scoped with `component`; never log secrets |
| Hot path | No allocation, no lock, no I/O in `policy.Snapshot.Evaluate` |
| Size limits | Lines ≤ 100 chars, functions ≤ 40 lines/statements, gocyclo < 8, ≤ 5 params |
| Formatting | gofumpt + goimports (stdlib / third-party / project groups) |
| Tests | stdlib + testify + mockery, `-race`, no network or real clock in unit tests |
| Checks | golangci-lint, deadcode, govulncheck, build, tests; same locally and in CI |
| Commits | Conventional Commits, imperative, **no AI signatures** |
| Branches | `type/description` + PR; the maintainer MAY push to `main` after `make check` |
| Releases | Tag on `main`, CI checks gate the release, goreleaser builds archives + image |
| Dependency updates | Renovate only; `govulncheck` in CI |

### Principles

- **One author:** code reads as if one person wrote it.
- **SOLID, the Go way:** one package = one responsibility; small interfaces; depend on
  interfaces, not concrete types; extend through interfaces, not type switches.
- **80/20 and YAGNI:** make the common case easy and the rare case possible. No abstraction
  before a second real use. "A little copying is better than a little dependency."
- **Explicit over clever:** a constant with a comment beats a config knob nobody sets;
  add knobs only when real use needs them.
- **Fail closed:** when in doubt, deny, and keep the last state that was fully valid.

---

## 2. Tools

```bash
make check                                   # ./scripts/pre-commit.sh, check-only
golangci-lint fmt --config .golangci.yml     # gofumpt + goimports
golangci-lint run --config .golangci.yml     # full linter set (section 12)
go tool deadcode -test ./...                 # unused exported code
go tool govulncheck ./...                    # known vulnerabilities
go test -race ./...                          # all unit tests, as in CI
go test -run '^$' -bench . -benchmem ./internal/policy/ ./internal/api/  # hot path only
make e2e                                     # end-to-end tests of the binary → docs/e2e
make bench                                   # benchmark without Docker → docs/benchmarks
make e2e-proxy                               # checks + benchmark behind nginx, Traefik, Caddy
                                             # (Docker, host only) → docs/e2e-proxy
scripts/bench.sh [--quick] [--out DIR]       # make bench with options
test/proxy/run.sh [--quick] [--out DIR] [--keep]   # make e2e-proxy with options
go tool mockery                              # regenerate mocks (.mockery.yaml)
make build                                   # ./gatekeeper with version info (ldflags)
./gatekeeper serve --config example/config.yaml
./gatekeeper validate --config example/config.yaml          # check config, print policies
./gatekeeper check --config example/config.yaml --policy admin --ip 192.0.2.1 \
    [--header K=V]
./gatekeeper healthcheck                     # GET /health of the admin listener (HEALTHCHECK)
./gatekeeper version                         # build info (also --version, -v)
```

- `--config`/`-c` defaults to `GATEKEEPER_CONFIG`, else `/etc/gatekeeper/config.yaml`.

- CI: `.github/workflows/checks.yml` (push to main, PRs, reused by the release).
- Release: push a `vX.Y.Z` tag on `main`; `release.yml` runs the checks, then goreleaser
  (`.goreleaser.yaml`) builds archives (linux/darwin, amd64/arm64) with the binary,
  `README.md`, `LICENSE` and `example/`, and a multi-arch image
  `ghcr.io/dombyte/gatekeeper` from `Dockerfile.goreleaser`.
- Local release dry run: `goreleaser release --snapshot --clean --skip=publish` (output in
  `dist/`).
- Build info: `main.{Version,Commit,BuildDate,GoVersion}`, set via ldflags by the Makefile
  and goreleaser; printed by `version`, logged at startup, exported as
  `gatekeeper_build_info`.
- Mocks: mockery v3 is a Go tool; `go tool mockery` generates them from `.mockery.yaml`
  into `internal/<pkg>/mocks`. CI checks them for drift (not part of `make check`);
  regenerate after changing an interface.
- Tool versions are pinned (`tool` directives in `go.mod`, the `version:` of the
  golangci-lint and goreleaser actions) and bumped deliberately, the same version locally
  and in CI. Go tools (mockery, deadcode, govulncheck) are `tool` directives, run with
  `go tool <name>` and bumped with `go get -tool <module>@vX.Y.Z`: pinned `go run`
  commands check their modules against sum.golang.org on every CI run, and a checksum-DB
  hiccup can fail CI. golangci-lint is not one: it would pull ~300 modules into the
  module graph and upgrade the app's own dependencies; its maintainers support only
  prebuilt binaries.
- Go itself is the `go` directive in `go.mod`: CI installs it (`go-version-file`), and
  `scripts/pre-commit.sh` sets `GOTOOLCHAIN` to it, so `make check` uses the same release
  even on a distro Go. A distro build's version (e.g. `go1.27.4-X:nodwarf5`) makes
  govulncheck skip the standard library without a warning. Raise the directive when a Go
  patch release fixes a standard-library vulnerability.

---

## 3. Project Structure

```
cmd/gatekeeper/          main package: cobra commands (serve, validate, check,
                         healthcheck, version), signal context, shutdown deadline, exit
                         codes, build info
internal/app/            composition root: config → settings, Create* factories, the
                         reloader (single writer of the snapshot), lifecycle of listeners,
                         watcher and list refreshers
internal/config/         main file + source files decoded strictly, ${VAR} expansion,
                         relative paths, defaults, validation with field paths, the
                         restart-only diff → read-only Config
internal/policy/         compiles Config + list tables + GeoIP into an immutable Snapshot:
                         policies by name, rules, matchers; Evaluate (the hot path)
internal/iplist/         list text parser, file and URL sources (size limit, conditional
                         GET, cache), table build (bart.Lite), refreshers for URL sources
internal/geoip/          MaxMind DB files → range tables (country, city locations, ASN),
                         change-aware Loader; geoiptest writes small test databases
internal/api/            State (what a request needs, swapped on reload), public and admin
                         handlers: peer check, client IP from trusted proxies,
                         /verify/{policy}, /denied/{policy}, /decide/{policy} (client
                         tokens by SHA-256), /check, /debug/state, /reload, /health,
                         /metrics; deny pages (rendered once, request values in
                         slots), recovery, admin token, decision log, server settings
internal/metrics/        Prometheus registry (owned, never the global one) and collectors
internal/watch/          directory watcher: change detection by file identity, debounce
internal/logging/        zerolog setup, rotation (timberjack), IP anonymiser
internal/util/           RequireAll/DependencyError, Clock, packed country codes, the
                         IP/CIDR parser; clocktest (fake clock)
internal/<pkg>/mocks/    mockery output (never hand-edited)
example/                 config.yaml (full reference, kept valid by a test), policies/
                         (lists and policies), lists/ (sample list files), docker-compose.yaml
                         (example deployment)
scripts/pre-commit.sh    local checks (make check)
scripts/bench.sh         benchmark without Docker (micro, HTTP) and report (make bench)
test/e2e/                end-to-end tests of the built binary (build tag e2e, make e2e)
test/bench/              load generator, benchmark data generator, report with SVG charts
test/proxy/              Docker Compose setup: gatekeeper behind nginx, Traefik and Caddy;
                         run.sh (end-to-end checks, then the proxy benchmark)
docs/e2e/                generated by make e2e: the result of every end-to-end test
docs/benchmarks/         generated by scripts/bench.sh: results, charts, README.md
docs/e2e-proxy/          generated by test/proxy/run.sh: checks, results, charts, README.md
```

Layout rules:
- `internal/` holds **all** project code; at most 3 levels below `internal/`.
- `test/` holds test programs and setups that run the binary from the outside (excluded
  from golangci-lint like other test code); nothing outside `test/` imports them.
- `pkg/` only for code meant for other modules, and only with user confirmation.
- Root files: `AGENTS.md`, `README.md`, `.golangci.yml`, `.goreleaser.yaml`,
  `.mockery.yaml`, `Makefile`, `renovate.json`, `Dockerfile`, `Dockerfile.goreleaser`,
  `.dockerignore`, `scripts/`, `example/`,
  `test/`, `docs/`.

---

## 4. Dependency Direction

```
cmd/gatekeeper     → internal/app, api (types), logging, metrics (types), cobra
internal/app       → config, policy, iplist, geoip, api, metrics, watch, logging, util,
                     errgroup, bart, zerolog
internal/api       → policy, util, bart, zerolog
internal/metrics   → policy (types), util, prometheus/client_golang
internal/policy    → config (types only), util, bart
internal/iplist    → util, bart, zerolog
internal/geoip     → util, maxminddb-golang/v2
internal/watch     → util, fsnotify, zerolog
internal/logging   → zerolog, timberjack
internal/config    → util, yaml (go.yaml.in/yaml/v4)
internal/util      → stdlib only
```

Layers: `cmd → app (composition root) → api (HTTP) → policy (decision) → data (iplist,
geoip)`. Dependencies flow down only; no import cycles.

Rules:
- Only `internal/app` names concrete types and wires them. Everything else talks through
  interfaces it declares itself: `api` declares `StateSource` (current state),
  `Recorder` (metrics), `Reloader` and `StateReporter`; `policy` declares `GeoLookup`,
  which `geoip.Data` implements. `app` implements `StateSource`, `Reloader` and
  `StateReporter`; `metrics.Recorder` implements `Recorder`.
- `config` is imported by `app` and, as a deliberate deviation, by `policy` for the rule
  types only (section 8). Every other package declares its own `Settings` struct.
- `policy` takes list tables as `*bart.Lite` values (data, not a dependency); it never
  loads, fetches or watches anything.
- `api` never imports `iplist`, `geoip` or `config`; what it shows on `/debug/state` comes
  through `StateReporter`.
- Nothing imports `cmd` or `internal/app`.
- Exported shared interface: `util.Clock` (used by `watch`, `iplist`, `api`, `metrics`).
  Every other interface is declared by its consumer.

---

## 5. Shared State and Ownership

gatekeeper has no database. What exists at runtime, and who writes it:

- **State** (`*api.State`): the compiled policy (`*policy.Snapshot`: policies, rules,
  matchers, list tables, GeoIP lookups), the trusted proxies, the forwarded header
  names, the status codes, the decision-log settings, the metrics recorder bound to
  this policy and the clients of `/decide` by token hash. Immutable once built. Held in one `atomic.Pointer` in `app`; **written
  only by the reloader goroutine**, read by every request with one atomic load. A request
  uses the state it loaded until it ends, also across a reload.
- **List tables** (`*bart.Lite` per list): built by `iplist` with `Insert` on a private
  table, then never modified (no `InsertPersist` per entry). A reload reuses the table of
  a list whose sources did not change.
- **Remote source state** (last good entries, ETag/Last-Modified, last success, errors):
  owned by that source's refresher goroutine; handed to the reloader as an immutable
  result over a channel.
- **Cache files** (`<cache_dir>/lists/<sha256 of URL and headers>.txt`): written only by the
  refresher of that URL, to a temporary file, synced and renamed.
- **GeoIP tables**: built by `geoip` when the reloader asks for it, from the file read
  into memory (never mapped: an updater rewriting it in place would crash the process);
  the data is released after the build.
- **Metrics**: counters are written by request handlers (bound per state, section 7);
  the state gauges (lists, sources, GeoIP, policies) are a `metrics.State` replaced by the
  reloader and read at scrape time.
- **Effective restart-only settings** (`server`, `admin`, `log` except `ip` and
  `decisions`): read once at startup; a reload compares against them and never changes
  them.

---

## 6. Lifecycle

gatekeeper is a **long-running** process.

### Startup (`gatekeeper serve`)
1. `cmd`: cobra parses flags (`--config`/`-c`, default `/etc/gatekeeper/config.yaml`);
   `signal.NotifyContext` for SIGINT/SIGTERM; build info logged.
2. `app.New`: `config.Load` (main file, sources, expansion, validation; all problems at
   once, one log line each), logger (output and rotation), metrics registry, GeoIP tables,
   all lists (files must parse; URLs are fetched, with the cache as fallback; a list
   without usable data fails startup), first snapshot. Any error ends the process
   (exit 1) before a port is opened.
3. `App.Run`: opens both listeners (a port that cannot be bound is an error, exit 1),
   starts the watcher, one refresher per URL source and the reloader; returns when the
   context is cancelled or a component fails.

### Reload
- **Triggers:** the watcher (main file, source files and directories, list files, GeoIP
  files), a refresher (new remote data), `POST /reload` on the admin listener (re-reads
  everything and refetches every URL source with a conditional request).
- **Pipeline (in the reloader, one at a time):**
  1. Config changed → `config.Load` + validation (deny page templates are read with it).
     Invalid → error logged, nothing changes. The deny pages are rendered; a template
     that does not render fails the reload.
  2. Restart-only settings that differ from the running ones → one warning naming the
     fields, `gatekeeper_restart_required` = 1; they keep their running values.
  3. Lists: unchanged lists keep their table; changed or new ones are rebuilt from their
     files and the latest remote results. A new URL source is fetched right away (bounded
     by its `timeout`, cache as fallback); without data the reload fails.
  4. GeoIP: a database whose path or file changed is rebuilt (about 1 s for a City file).
  5. Compile the snapshot, swap the pointer, update the gauges, log one info line.
  6. Commit the lists: only now are sources the new configuration no longer uses
     dropped and their refreshers stopped (a failed reload still needs them).
- Any failing step fails the whole reload: the old snapshot stays, the failure is logged
  once and counted (`gatekeeper_reloads_total{result="failure"}`,
  `gatekeeper_last_reload_successful` = 0).
- A configuration that was read and not applied stays **rejected** until one is: list and
  GeoIP changes are still applied to the running configuration (first, when it is
  already rejected, as the disk may wait for a dead URL), the gauge stays 0 and
  `/debug/state` keeps its error. Any file change while rejected tries the configuration
  on disk again, and the files only it names are watched as well, so a list or GeoIP file
  that arrives or is repaired later applies it, as do a missing template or source path
  (`config.Load` returns the Config with its error, only to name those files). A missing
  path is seen when at most its own directory is missing too. One
  rejected because a URL list had no data is also tried again after 1 min, doubling up
  to 1 h. Watches are set before a configuration is applied, so an edit made meanwhile is
  not lost.
- `POST /reload` has no write deadline (a new URL source may take longer than
  `server.write_timeout`; the fetch timeouts bound it); during shutdown it fails.
- A refresher whose fetch fails keeps its last good entries and retries after 1 min,
  doubling up to its `refresh` interval; it triggers no reload.

### Shutdown and supervision
- SIGINT/SIGTERM cancel the context: `/health` answers 503, both servers stop accepting
  and drain in-flight requests (`http.Server.Shutdown`, at most 10 s), then the watcher,
  refreshers and reloader stop. `main` exits 1 when everything has not ended 15 s after
  the signal. No second-signal "force" mode: the deadline is the force.
- A component that ends unexpectedly (a listener fails while serving, the watcher
  cannot be created) makes `Run` return an error; the process exits 1 and the container
  runtime (`restart: unless-stopped`) restarts it. No in-process restart.
- Ordinary failures (a fetch, a broken file, an invalid edit) never stop the process:
  they are logged, counted, and the last good state keeps serving.

- A signal during startup cancels the list fetches; the process exits 0.

### Rules (MUST)
- Every goroutine has an owner that starts it and waits for it to end (`App.Run` uses an
  `errgroup`).
- Waiting loops (debounce, refresh schedule, retry backoff) use the injected `util.Clock`;
  tests use `util/clocktest`.
- `os.Exit` only in `main`; everything else returns errors.
- Every outgoing call has a timeout (URL fetch: the source's `timeout`, default 30 s).

---

## 7. Behaviour Reference

### Configuration
- One main YAML file with `version: 1`, plus the files of `sources` (a file, or a
  directory whose `*.yaml`/`*.yml` are read in name order, not recursive). Template with
  every option: `example/config.yaml` and `example/policies/`. Main file keys: `version`,
  `server`, `admin`, `log`, `cache_dir`, `trusted_proxies`, `request`, `response`,
  `geoip`, `sources`, `lists`, `policies`, `clients`. Source files: `lists`, `policies`
  and `clients` only.
- A file holds one YAML document (a second one after `---` is refused, not ignored), and
  an alias inside its own anchor is refused.
- Decoding is strict: unknown keys and type errors name file, path and line, e.g.
  `policies/policies.yaml: policies.admin[0].allow.lisst: unknown key (line 14)`;
  validation errors name file and path. Durations are strings with a unit; sizes are
  strings with a unit (`64MiB`, `500KB`). A file over 16 MiB is refused. YAML anchors
  work; top-level keys starting with `x-` are free (a place for anchors).
- `response.deny_page`: `template` (file, ≤ 1 MiB), `data` (string map, the template's
  `.Data`), `policies` (per policy name: `template` and/or `data`; the policy's data is
  merged over the default data, a missing template is the default one). Without a
  default template a deny without a policy page stays plain text. `request.id_header`
  (optional) names the header with the proxy's request ID.
- `${VAR}` and `${VAR:-default}` in scalar values are expanded once at load time from the
  process environment; `$$` is a literal `$`. An unset variable without default is an
  error with the field path, and so is a `${` without `}` or without a name. A default is
  taken as written and may not contain `$`. Secrets
  (admin token, list headers, API keys in header matchers) come in this way, never written
  into committed files.
- Relative paths (`sources`, list `file`, `geoip`, `cache_dir`, `log.file`) resolve
  against the directory of the file that contains them.
- Validation returns all problems at once, with field paths: `trusted_proxies` not empty
  and valid CIDRs; names of lists and policies unique across all files (a
  duplicate names both files) and `^[a-z0-9][a-z0-9._-]*$`; every `list` and `use`
  reference exists; no `use` cycle (reported as `a → b → a`); every policy has at
  least one rule; every matcher has a non-empty value list
  and no empty value (an unset `${VAR:-}` in `equals` would otherwise match an empty
  header), and `header` is not an empty map (it would match every request); no key is
  written with a null value (a bare `list:`, `name:` or `country: ~` would silently drop
  the matcher or default the field — checked before `${VAR}` expansion, so a value from a
  variable is handled by the expander, and a quoted `""` stays a value); no `header`
  matcher on `Host` (net/http keeps it out of the header map, and the auth request's
  host names gatekeeper) or on a hop-by-hop / `Upgrade` header
  (the proxy strips those from the auth request, so the rule is dead); CIDRs in
  `trusted_proxies` and `cidr`
  without host bits (`10.1.2.3/8` is a typo, not `10.0.0.0/8`); the removed keys of the
  host and path selection (`routes`, `request.host_header`/`uri_header`/
  `method_header`/`lowercase_paths`, the `method`/`path`/`path_exact`/`path_regex`
  matchers) are unknown keys, so an old configuration fails instead of losing rules;
  country codes are two uppercase letters, regions `CC-XXX`, continents one of `AF`,
  `AN`, `AS`, `EU`, `NA`, `OC`, `SA`; regexes compile; `country` and `continent` need
  `geoip.country` or `geoip.city`, `region`/`city` need `geoip.city`, `asn` and
  `asn_org` need `geoip.asn`; a `time` matcher has `weekdays` or `hours`, a zone that
  loads (`Local` is refused: the host's zone is not visible in the configuration),
  weekdays `mon`…`sun` or ranges `mon-fri`, hours `HH:MM-HH:MM` with start ≠ end; `allow_status` 2xx and `deny_status` 4xx/5xx;
  `request.id_header` a valid header name; `deny_page.data` only with `deny_page.template`, every `deny_page.policies` key an
  existing policy with a template or data, and a template here or in the default; the
  template files are readable (rendering is checked when the state is built, also by
  `validate`); URL sources are `https://`
  only; `refresh` ≥ 1m; sizes > 0; `refresh`, `timeout` and `headers` only on URL
  sources; client names unique across all files and like policy names, `token`
  the SHA-256 of the token, 64 hex digits (either case; the token itself is refused) and different for every client, `policies` not empty and
  every entry an existing policy.
- **Restart-only:** `version`, `server.*`, `admin.*`, `log.*` except `log.ip` and
  `log.decisions`. Everything else is applied at runtime.
- `example/config.yaml` and `example/policies/` stay complete, commented and valid
  (`TestLoad_ExampleConfig`, which sets the variables the examples reference); every new
  option is added there in the same change.

### Request handling (`/verify/{policy}`)
1. **Peer check:** the TCP peer (`RemoteAddr`) must be in `trusted_proxies`, otherwise
   deny, reason `untrusted_peer` (the request did not come through the proxy).
2. **Client IP:** the values of `request.client_ip_header` (all header lines, comma
   separated) are read from right to left; the first address that is not a trusted proxy
   is the client. All trusted → deny, reason `bad_request` (the proxy did not name the
   client, e.g. it saw only a CDN; a proxy's address is never decided as a client's).
   Missing or unparsable → deny, reason `bad_request`. IPv4-mapped IPv6 is unmapped,
   zones are refused.
3. **Evaluate** by the named policy of the current snapshot; an unknown name → deny,
   reason `unknown_policy` (warning logged, name truncated to 64 bytes); write the
   response (section "Deny page"); record metrics; log per `log.decisions`.
- `/verify/{policy}` accepts every HTTP method (Traefik and Caddy send GET, nginx the
  original method); the method plays no part in the decision.
- Forwarded host, URI and method headers are not read: nothing the client can get
  forwarded selects the rules. Policy names are case-sensitive.
- The public handler matches its paths directly (a `ServeMux` allocates per request);
  `/verify`, `/verify/` without a name, a name with a `/` (also for `/denied/` and `/decide/`) and any
  other path are 404.
- The header matcher sees the headers of the auth request, which the proxies copy from the
  original request.
- Paths are the proxy's job: its location or router matching decides the route, so the
  path it matches must be the path the backend serves (README "Reverse proxy setup":
  a deny catch-all, Traefik `encodedCharacters`). `test/proxy/run.sh` checks the
  repository's setups for path tricks.

### Programs without forward auth (`/decide/{policy}`)
- `POST /decide/<policy>` on the public listener with `Authorization: Bearer <token>`
  and the body `{"ip": "…", "headers": {"Name": "value"}}` (≤ 64 KiB, unknown fields
  refused, `headers` optional). The client is found by the SHA-256 of the token
  (`clients.<name>.token`, which holds only that hash); a missing, malformed or unknown token, or more than
  one `Authorization` header, is `401` with `WWW-Authenticate: Bearer` and no body,
  and is neither decided, logged as a decision nor counted (a sampled warning names the
  peer). Another method is `405` with `Allow: POST`.
- No peer check and no client IP header: the token identifies the caller, the body
  names the client (unmapped, zones refused, as in `/check`). Body headers are set with
  their canonical names; the evaluation is the one of `/verify`, also the time.
- A policy the client is not configured for is denied as `unknown_policy` (the answer
  does not reveal which policies exist); a body that does not decode or an IP that does
  not parse is `bad_request`.
- Answer: `allow_status` with `{"allowed":true,"ref":"…"}` or `deny_status` with
  `{"allowed":false,"ref":"…"}` (`application/json`, `no-store`, `nosniff`); never a
  policy, rule or error text. The reference is the first value of `request.id_header`
  of the decide request when it is a plain token, otherwise generated, on every answer
  with a body (`allow_status: 204` has none).
- Logged and counted like `/verify` (`endpoint="decide"`), the decision log line with
  `client`.

### Deny page
- A deny is answered with the deny page of the named policy (its own, else the default;
  none → `Forbidden` as `text/plain`) when an `Accept` value of the request contains
  `text/html`; everything else gets the plain body. Headers: `text/html; charset=utf-8`,
  `nosniff`, `no-store` and a `Content-Security-Policy` that allows inline styles and
  `data:` images only (the page is served on the protected host, where every other
  resource is denied too).
- The template (`html/template`, `missingkey=error`) sees `.Data`, `.Status`,
  `.StatusText`, `.ClientIP`, `.Time` and `.Ref`; never the policy, rule or headers. It
  is executed once per state, with markers of letters and digits for the three request
  values (html/template leaves them unchanged in every context); the output is split at
  the markers. A deny writes the parts and the values (address or `unknown`, RFC 3339 in
  UTC from the handler's clock, reference) into a pooled buffer: no allocation, no
  escaping needed (the values contain no character that needs it).
- Reference: the first value of `request.id_header` when it is 1–64 letters, digits,
  `.`, `_` or `-`; otherwise, for a deny with a page, 16 random hex digits
  (`math/rand/v2`: unique enough to find a log line, no secret). It is logged as `ref`
  (also on allowed requests with `log.decisions: all` when the header has one).
- `/denied/{policy}` (any method) answers `deny_status` with the page of that policy
  (default page for an unknown name) for the peer and client IP of the request, with the
  header's reference or a new one. It decides, logs and counts nothing: nginx's
  `auth_request` drops the body of the auth response, so its `error_page` fetches the page
  there, passing `$request_id` on both requests (README).

### Rules and conditions
- Every policy is callable by its name (`/verify/<name>`); the names of its rules are not
  (a name never contains `/`). A policy's rules are flattened at compile time (`use`
  inserts the used policy's rules, nested ones too), once per policy that is compiled, so
  a building block such as `baseline` is both callable and inserted wherever it is used;
  a warning (unknown city) is reported once. Checked top to bottom; the first rule whose condition matches decides
  with its action. No match → deny, reason `default_deny`. There is no precedence.
- Rule: exactly one of `allow`, `deny`, `use`; optional `name` (else its position after
  flattening, `#1`, `#2`, …; a rule inserted by `use` is shown as `used/name` or
  `used#n`).
- Condition: `always`, or a map; all keys must match (AND), list values match if any
  matches (OR). Combinators `all`, `any`, `not`. Matchers: `list`, `cidr`, `continent`,
  `country`, `region`, `city`, `asn`, `asn_org`, `header` (`present`, `absent`, `equals`,
  `prefix`, `suffix`, `contains`, `regex` (RE2); `equals` compares in constant time;
  values are case-sensitive), `time` (`zone`, `weekdays`, `hours`). Header names match
  ignoring case. `-` and `_` are alike only where that makes the decision stricter: CGI,
  PHP and WSGI backends read `X_Debug` as `X-Debug`, so a deny on one sees the other,
  while an allow matches the written name only (a client could add the other spelling next
  to a header the proxy set). Every `not` and `absent` turns this around; it is fixed at
  compile time.
- GeoIP values are looked up lazily, at most once per request and value (country,
  continent, location, AS number), only when a matcher (or the country metric) needs
  them. An IP without data matches no `continent`, `country`, `region`, `city`, `asn` or
  `asn_org` value.
- `city` names are compared case-insensitively with the English name (`names.en`) and
  resolved to location IDs when the snapshot is built; `asn_org` names are compared
  whole and case-insensitively with `autonomous_system_organization` and resolved to AS
  numbers (an `asn` node) the same way. A name the database does not know is a warning
  (the database, not the config, decides which names exist), not an error.
- `time` decides at the request's `Time` (`/check`, `gatekeeper check --time`) or, when
  that is zero, at the snapshot's clock, read once per evaluation and only when a `time`
  matcher is evaluated. It compiles to the zone (`*time.Location`, loaded once per
  compile), a weekday bitmask and a bitset of the 1440 minutes of the day; a range
  whose end is before its start is set over midnight. Weekday and minute are checked
  independently in the zone's local time, so DST follows the zone.
- Matchers are compiled into a tree of tagged structs evaluated with a `switch`
  (`node.match(*evalCtx)`): static calls keep the evaluation context on the stack, an
  interface method would make it escape. Lists, CIDRs and the trusted proxies are
  `bart.Lite`, countries, continents, locations and minutes bitsets, AS numbers a sorted
  slice. The
  evaluation context holds copies of the request fields, not a pointer to the request
  (escape analysis is field-insensitive: the GeoIP interface call would otherwise move
  every caller's request to the heap).
- Within one condition the matchers run cheapest first: headers, lists and CIDRs, `time`,
  GeoIP, then `all`/`any`/`not`.

### IP lists
- Sources: `file` (path) or `url`, each with `max_size` (default 64MiB); URL sources also
  `refresh` (default 1h), `timeout` (default 30s), `headers`. Entries of all sources are
  merged into one table.
- Text format: one IP or CIDR per line; `#` and `;` start a comment; blank lines ignored;
  IPv4 in IPv6 unmapped. Any other line fails the source with `source: line N: …`, also
  a CIDR with host bits set (a typo, or a line cut while the file is written:
  `203.0.113.0/2`). A file may be empty; a URL response without entries
  fails.
- Tables are built with `Insert`, then `AggregatePersist` merges overlapping and adjacent
  prefixes (same coverage, less memory: the example blocklist of 32 719 entries becomes
  22 494 prefixes); `list_entries` counts the aggregated prefixes.
- URL fetch: HTTPS certificates are always verified; at most 3 redirects, never from HTTPS
  to HTTP, and a redirect to another host gets none of the source's `headers` (net/http
  drops only `Authorization` and `Cookie`); `If-None-Match`/`If-Modified-Since` from the
  last success (304 = unchanged, and so is a body with the same entries);
  a body over `max_size` fails (after decompression). URLs are logged and labelled (path segments that look like keys, 20+ letters and digits
  without a '.', show as `REDACTED`; sources that then look alike share one series)
  without userinfo and query; errors of the HTTP client are redacted the same way.
- Cache: `<cache_dir>/lists/<sha256 of URL and headers>.txt` plus `.json` with the validators
  (directory 0700, files 0600), written to a temporary file, synced and renamed. The
  name includes a hash of the source's `headers` (none: the URL alone): sources with
  other headers may get other content (so rotating a key while its server is down leaves
  no cache to fall back to). A copy from before, named by the URL alone, is used until
  one is stored under the new name, then removed.
- Startup: a file must load; a URL that cannot be fetched uses its cache file; neither →
  startup fails. A cache file without entries counts as none (like an empty response).
  Runtime: section 6. A file source that had entries and now reads empty (an in-place
  rewrite caught mid-write, or an incident) keeps its last good table instead of emptying
  the list (fail closed; warned and counted), until the file has entries again or the
  next restart. An always-empty file stays allowed. Replace a list file by writing a new
  file and renaming it over the old one.

### GeoIP
- `geoip.country`, `geoip.city`, `geoip.asn`: optional paths to MaxMind DB files with the
  GeoLite2 field names (MaxMind GeoLite2/GeoIP2, DB-IP Lite). The database type in the
  file's metadata must match the key. Nothing is bundled or downloaded; an external
  updater replaces the files and the watcher reloads them.
- Build: every network of the file (`Networks()`), decoding only the needed fields:
  - Country → the ISO code packed as two bytes and the continent (`continent.code`)
    packed as one.
  - City → an index into a slice of locations (country, continent, region `CC-XXX` from
    the first subdivision, lowercased English city name).
  - ASN → the AS number; plus the organisations (`autonomous_system_organization`)
    sorted by AS number, for `/check` and, scanned case-insensitively, for `asn_org`.
- Table (`ranges.go`): per address family a sorted slice of range starts and one of
  `uint32` values covering the whole space (gaps are value 0, neighbours with the same
  value are one entry), plus a bucket index of the first 16 address bits. A lookup is a
  binary search within the address's bucket. The networks must come in ascending order
  without overlap (the order of the tree walk); anything else fails the build.
- `country` and `continent` use the Country database when set, else the City database. A
  network without a `country` takes its `registered_country` (anycast and some provider
  ranges have only that); a `country` rule therefore also matches those ranges. The
  continent is the record's own; a network with only a continent has no country.
- A client address that embeds an IPv4 address — 6to4 (`2002::/16`) or NAT64
  (`64:ff9b::/96`) — is mapped to that IPv4 address before every lookup, so it is located
  by its IPv4 data instead of appearing to have none. IPv4-mapped IPv6 is already unmapped
  by the request layer. The mapping is on lookup, so the tables hold the IPv4 tree once.
- Files are read into memory for the build, never memory-mapped: an updater that
  rewrites a file in place would otherwise crash the process (SIGBUS).
- A file that cannot be opened, has the wrong type or has no networks fails startup or
  the reload.

### Endpoints
Public listener (`server.listen`):
- `/verify/{policy}`: any method; `allow_status` with an empty body, or
  `deny_status` with the body `Forbidden` (`text/plain`) or the deny page. No details
  about the policy or rule in the response (proxies pass a deny response to the client).
- `/denied/{policy}`: any method; the deny page, see "Deny page".
- `POST /decide/{policy}`: for programs with a client token, see "Programs without
  forward auth".
- `GET /health`: 200 `{"status":"ok"}` while serving, 503 during shutdown.

Admin listener (`admin.listen`; with `admin.token` every endpoint except `/health` needs
`Authorization: Bearer <token>`, compared in constant time; without a token, every
endpoint except `/health` answers only requests whose `Host` is an IP address,
`localhost` or a name without dots, against DNS rebinding; cross-origin browser POSTs
are refused, `http.CrossOriginProtection`):
- `GET /health`: as above.
- `GET /metrics`: Prometheus text format.
- `POST /check`: JSON `{policy, ip, headers, time}` (body ≤ 64 KiB, unknown fields
  refused; `policy` and `ip` required, `time` RFC 3339, default now) → `{allowed, reason,
  policy, rule, geo: {continent, country, region, city, asn, asn_org}}`; the same
  evaluation as `/verify/{policy}` without peer check; no decision log line.
- `GET /debug/state`: configuration files, policies with their flattened rules, lists with
  IPv4/IPv6 sizes (`Size4`/`Size6`, never by iterating) and per-source status (up,
  entries, last success, last error, error count), GeoIP databases (type, path, build
  date, networks), the clients with their policies (no token hashes), last reload
  (time, trigger, result, error), pending restart fields.
  It contains no secrets: no tokens, no header values, URLs without userinfo and query.
- `POST /reload`: runs the reload pipeline now and returns its result (200 or 500 with
  the error); every URL source is also asked to refetch, and its new data is applied when
  it arrives.
- Startup warns when `admin.listen` is not a loopback address and `admin.token` is
  empty.

### Responses and errors
- Every condition that prevents a safe decision is a deny with `deny_status`, never a 5xx
  that a proxy might treat differently. A recovered panic is answered with
  `deny_status` and logged as an error with the stack.
- Reasons (log field `reason`, metric label): `rule`, `default_deny`, `unknown_policy`,
  `untrusted_peer`, `bad_request`, `internal_error`.

### Logging
- `log.level`, `log.format` (`json`, `console`), `log.file` (empty = stdout) with
  `log.rotate` (`max_size_mb`, `max_age_days`, `max_backups`, `compression`:
  `none`/`gzip`/`zstd`; timberjack). The file is opened in append mode, never truncated.
- Decision log (`log.decisions`: `deny` default, `all`, `none`) at info: `decision`,
  `reason`, `policy`, `rule`, `ref` when there is one, `ip`, `country` when known, and
  `client` for `/decide`.
  Header values are never logged (`ref` from `request.id_header` is checked to be a
  plain token first).
- `log.ip`: `full` (default), `truncate` (IPv4 to /24, IPv6 to /48), `none` (field
  omitted). Applies to every log line with a client IP (decision log, untrusted peer).
- Warnings about single requests (untrusted peer, unknown policy) are sampled (5 per
  minute), so a client hammering the public port cannot flood the log; the metrics count
  every request.

### Metrics
Own registry (never `prometheus.DefaultRegisterer`), Go and process collectors included.
Policy and rule counters are bound once per state, request and country counters on first
use (so only combinations that occurred appear); recording a decision is a few atomic
adds without allocation (about 35 ns). Series of removed policies and rules are deleted
after a reload; list, source and GeoIP series come from the current state at scrape
time.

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
| `gatekeeper_geoip_build_timestamp_seconds` | `database` | build date from the file's metadata |
| `gatekeeper_reloads_total` | `trigger`, `result` | `config`, `list`, `geoip`, `manual` |
| `gatekeeper_last_reload_successful` | | 1/0; 0 while the configuration is rejected |
| `gatekeeper_last_reload_success_timestamp_seconds` | | last applied snapshot |
| `gatekeeper_restart_required` | | 1 when restart-only settings changed |

### Watching
- The watcher watches the **directories** of all watched files and every source
  directory (fsnotify), so editors that write a new file and rename it, and Kubernetes
  ConfigMap updates (a swapped `..data` symlink), are seen. A file reached through a
  symbolic link is also watched in its target's directory.
- The parents of those directories are watched too: a directory replaced as a whole
  (renamed away, created again) is watched again at once and its files count as
  changed.
- A lost-events error from fsnotify (kernel queue overflow) triggers a full reload.
- A file counts as changed when its size, modification time or identity
  (`os.SameFile`, following symlinks) differs from the last load; a source directory
  when its set of `*.yaml`/`*.yml` files differs. Other events are ignored.
- Debounce: 500 ms after the last relevant event, one reload with the trigger of the
  changed files; events during a reload cause one more reload afterwards, never a lost
  change.
- The set of watched paths is replaced after every successful load (new list files,
  sources and deny page templates are watched, removed ones dropped). A template counts
  as configuration (trigger `config`).

### CLI
- `gatekeeper serve`: section 6.
- `gatekeeper validate`: loads and validates the config, parses the local list files and
  opens the GeoIP files (URL sources are not fetched: `not checked`); prints the policies in
  name order with their flattened rules, the lists with sizes and sources, the clients
  with their policies, and the GeoIP databases. Exit 0 valid, 1 invalid.
- `gatekeeper check`: loads everything like `serve` (URL sources fetched, cache read but
  not written), evaluates one request from flags (`--policy` and `--ip` required, repeated
  `--header K=V`, `--time` RFC 3339, default now) and prints
  the decision. Exit 0 allowed, 2 denied, 1 error.
- `gatekeeper healthcheck`: GET `/health` of the admin listener (a wildcard address is
  reached on loopback), exit 0 when it answers 200; the image's `HEALTHCHECK`. It reads
  only `admin.listen` of the main file (from the `admin` block alone when the file is no
  YAML; the default address when that block is unusable), so a rejected configuration
  does not make the running instance unhealthy.
- `gatekeeper token`: prints a new client token (`crypto/rand.Text`, 128 bits) and its
  SHA-256 for `clients.<name>.token`; needs no configuration.
- `gatekeeper version` (also `--version`, `-v`): build info.
- `--log-format console|json` on every command (messages before the configuration is
  loaded); `gatekeeper` without a command prints help and exits 1.

---

## 8. Design Decisions

- **First-match rules, default deny, no precedence:** like a firewall, the order says what
  wins, so a reader sees the outcome without knowing a precedence model. An override
  (admins despite the blocklist) is an allow above the deny. Implicit whitelist/blacklist
  modes and `precedence` were dropped: they made the same rule mean different things.
- **The proxy names the policy, gatekeeper never reads the URL:** gatekeeper used to
  select a route by forwarded host and path and to normalise the path itself. That
  made the decision depend on headers gatekeeper cannot authenticate (a proxy that passes
  a client's `X-Forwarded-Uri` let the client choose the rules) and on a second reading
  of the URL that had to match the proxy's and the backend's exactly (encoded `?`/`#`,
  Unicode, case, dot segments). With `/verify/<policy>` the policy is part of the proxy's
  configuration and the URL is read once, by the proxy that also routes the request.
  Cost: path-level policy is one proxy location per policy, and the path tricks are the
  proxy's to refuse (README; Traefik needs `encodedCharacters`), checked by
  `test/proxy/run.sh`. Method restrictions also live in the proxy.
- **Policies only, no routes:** with the URL gone, a route was a named list of rules,
  exactly what a policy is. One concept: every policy is callable, `use` composes them.
  A building block called directly is no hole: the proxy picks the name (an unknown one
  is denied), and a block that only denies ends in `default_deny`.
- **Structured matchers, no expression language:** CEL, expr-lang and Rego were
  considered. None knows IP ranges, lists or GeoIP (they would be custom functions
  anyway); expressions cannot be indexed, are harder to validate with field paths and
  harder to read in a policy review. Combinators `all`/`any`/`not` make the matchers
  complete for boolean logic; new needs are new matchers. An `expr` matcher MAY be added
  later if a real case cannot be expressed.
- **GeoIP in range tables, not mmdb at request time, not bart:** the mmdb reader took
  132 ns per lookup with decoding. GeoIP networks never overlap, so the longest-prefix
  match of a trie is not needed: sorted range starts with a 16-bit bucket index, after
  merging neighbours with the same value, hold the same data in a third of the memory
  of `bart.Table` (GeoLite2 Country + City + ASN: 155 MB → 53 MB; City 5.8 M networks
  → 3.3 M ranges, 37 MB) with the same IPv4 lookup time (about 24 ns; IPv6 9 ns against
  bart's 5 ns, still 0 allocations). Built tables were checked against bart at every
  network boundary of the real files. The lookup is written once per family: through
  a generic method it took 14 ns more. Cost: a build of about 1 s for a City file.
- **Time from the snapshot's clock, read lazily:** a `time` matcher makes the decision
  depend on more than the request, so the time is an input of `Evaluate` like the
  headers: `Request.Time` when the caller names one (`/check`, `check --time`, tests),
  else the injected `util.Clock`, read once per evaluation and only when a `time` node
  runs; policies without one never read the clock (about 20 ns saved per request).
  Minutes in a bitset make a lookup one bit test; weekdays and hours are independent
  (no "Friday 22:00 until Saturday 06:00" span), which keeps the matcher one line to
  read. Zones are IANA names (the image has tzdata); `Local` is refused.
- **`asn_org` resolved at compile time, whole names:** organisation names become AS
  numbers when the snapshot is built, so a request does the one ASN lookup it does for
  `asn`. Names compare whole (case-insensitive), not as substrings: `Amazon` as a
  substring would also match unrelated organisations; the exact name is shown by
  `/check`, and an unknown name is a warning like an unknown city.
- **One immutable snapshot, one writer:** the request path does one atomic load, no lock.
  The reloader builds the next snapshot completely before the swap, so a reload is all or
  nothing, and rules always fit the lists they reference.
- **Fail closed everywhere:** an untrusted peer, a missing header, an unknown policy, a
  panic, an empty config and a failed list all end in deny or in keeping the last good
  state. A failed list never becomes an empty list (which would open a blocklist); nor
  does a file source that had entries and now reads empty (an in-place rewrite or
  incident): it keeps its last good table. A config key written with no value is an error,
  not a silently dropped matcher, and an expanded `${VAR}` that holds a null token stays a
  string rather than blanking the field (`admin.token`).
- **Client IP from the right:** the leftmost `X-Forwarded-For` entry is whatever the
  client sent; only entries added by trusted proxies are trustworthy. `trusted_proxies`
  is required for the same reason. A header with trusted proxies only is denied rather
  than read as the leftmost proxy: behind a CDN that the proxy does not trust, every
  visitor would otherwise be decided as the CDN, and rules for private ranges would
  let the internet in. A client inside a trusted range cannot be told apart from a
  proxy; `trusted_proxies` must list proxies, not whole networks.
- **Only the client IP header belongs to the proxy:** gatekeeper cannot tell whether it
  was set by the proxy or passed on from the client; reading it from the right and
  requiring `trusted_proxies` covers that. No other forwarded header decides anything;
  `request.id_header` is only shown and logged, and only as a plain token (a client
  behind a proxy that does not set it can choose its own reference, nothing more).
- **No silent widening of ranges:** a CIDR with host bits set is refused, not masked: a
  typo or a truncated list line would otherwise widen an allow list.
- **Remote lists with a disk cache:** a feed outage must neither open nor block the gate,
  also across a restart; the last good copy covers both. Conditional requests keep
  refreshes cheap.
- **One main file plus sources:** settings live in one place; what changes often (lists,
  policies) can be split into files and directories, and later come from other
  source types (HTTP) through the same loader. Restart-only settings are only those that
  cannot change on a running process (listeners, log output).
- **Watch directories and compare file identity:** watching a file loses it after the
  first atomic save; comparing identity catches ConfigMap symlink swaps that produce no
  event for the file name.
- **Own Prometheus registry:** the global default registry is package-level state.
- **Own load generator (`test/bench`), not wrk/oha/k6:** it needs only Go (no install,
  same version for everyone), knows the scenarios and checks every answer's status
  before measuring, corrects coordinated omission at fixed rates, and costs less CPU
  per request than gatekeeper, so the server is what is measured.
- **Pre-rendered deny page with slots:** rendering a template per deny would allocate on
  every request and run user templates on the hot path. Rendering once per state with
  markers keeps a deny a few appends into a pooled buffer, makes a broken template a
  failed reload (the old page stays) instead of a broken response, and leaves html/template's
  contextual escaping intact. The price: request values can be printed, not used in
  conditions. Policy and rule are not offered to the template: the page goes to the
  client. The page is sent only to clients that accept HTML, so APIs keep the
  plain body.
- **`/denied/<policy>` for nginx:** `auth_request` keeps only the status of the auth
  response. A second endpoint that renders without deciding keeps the decision log and
  metrics at one entry per request; nginx's `$request_id`, shared by the subrequest and
  the `error_page` redirect, ties the page to the decision's log line.
- **Standard library router:** three public and five admin routes need no router library;
  `net/http` patterns are enough (chi dropped).
- **YAML with go-yaml, no viper:** strict decoding with field paths and lines; viper
  lowercases map keys and cannot report unknown keys.
- **Deviation: `policy` imports `config` types:** the rule tree (policies, rules, nested
  conditions) is the config; mirroring it as `policy` settings would duplicate a dozen
  types for no gain. `config` has no logic dependencies, so the edge cannot create a
  cycle. All other packages follow the settings rule.
- **URL sources over https only:** an allow list fetched over plain http could be
  rewritten in transit to let anyone in.
- **Aggregated list tables:** merging overlapping and adjacent prefixes keeps the
  coverage and saves memory; the metric counts prefixes, not input lines.
- **No decision headers in responses:** proxies pass deny responses to the client;
  rule names would leak the policy. Debug information is on the admin listener.
- **Deny with `deny_status`, also for internal errors:** a 5xx from an auth service is
  handled differently by each proxy (some retry, some pass it on); a deny is the same for
  all.

- **`/decide` for programs without forward auth, with hashed tokens:** a program that
  is not behind a proxy cannot be checked by its address, so it is authenticated by a
  token and names the client in the body. The configuration holds only the token's
  SHA-256, so a configuration file, backup or `/debug/state` that leaks gives no access.
  A plain hash, not bcrypt/argon2: tokens are 128 random bits from `gatekeeper token`,
  so a fast hash cannot be reversed, and a slow one would cost milliseconds per request
  and make the endpoint a CPU sink for wrong tokens. The client is a map lookup by the
  hash of the presented token; its timing tells an attacker only about hashes of their
  own guesses. Tokens and clients are runtime configuration (rotation by reload);
  `policies` is required, so a new client can ask for nothing by accident. The answer is
  minimal (decision and reference): the program may pass it on to its user.
  Rejected: a separate listener (one more port for one endpoint), the admin `/check` (its
  token also unlocks `/reload`), a peer allow-list per client (YAGNI, the proxy or a
  firewall can do it).

Design decisions that are not obvious from the code go here, not into long code comments.

---

## 9. Architecture Rules

### 9.1 Dependency injection (MUST)
- Every dependency a type uses (clock, HTTP client, logger, recorder, snapshot provider)
  is passed in through its constructor. Nothing is created inside methods.
- Dependencies are **interfaces declared by the consumer**, next to the code that uses
  them, and kept small (only the methods the consumer calls).
- Exception: a package MAY export its own interface when several consumers share exactly
  the same contract; section 4 names these.

```go
// Declared in package api, next to the handler that calls it.
type StateSource interface {
    Current() *State
}
```

### 9.2 Composition root (MUST)
- Exactly one place wires the application: `internal/app`. It is the only code that
  names concrete types and creates them through `Create*` factory functions.

```go
// internal/app: the registry gets its concrete HTTP client, clock and logger here.
a.lists, err = iplist.NewRegistry(iplist.Settings{CacheDir: a.running.CacheDir},
    iplist.Deps{Client: iplist.NewClient(), Clock: a.clock, Log: a.component("iplist")})
```

- Configuration types are mapped onto the other packages' settings in
  `internal/app/convert.go` (`listSpecs`, `requestSettings`, `logSettings`, …).

### 9.3 Required dependencies (MUST)
- All dependencies are **required**. The constructor validates them once and returns a
  typed error naming the missing field. A nil dependency is a wiring bug and fails at
  startup, never as a nil-pointer panic later.
- No optional components hidden behind `if x != nil` checks. A feature that can be
  switched off is a separate component, or data that may be absent: `geoip.Data` with
  no database answers every lookup with `ok == false`.
- Missing **data** (no GeoIP entry for an IP) is normal and returns an explicit answer
  (`ok == false`), not a panic and not a generic error.

```go
var ErrMissingDependency = errors.New("iplist: missing dependency")

func NewRegistry(s Settings, d Deps) (*Registry, error) {
    if err := util.RequireAll(ErrMissingDependency,
        util.Requirement{Name: "Client", OK: d.Client != nil},
        util.Requirement{Name: "Clock", OK: d.Clock != nil},
    ); err != nil {
        return nil, err // *util.DependencyError naming the field, wrapping the sentinel
    }
    …
}
```

### 9.4 Functional options (MAY)
For optional **settings** with a sensible default, when there are three or more of them.
Never for dependencies (see 9.3).

### 9.5 Forbidden patterns (MUST NOT)

```go
var logger = zerolog.New(os.Stdout)   // package-level logger (also: global zerolog/log)
var instance *Service                 // singleton
var cache = NewCache()                // package-level state
var lookup = map[string]int{...}      // package-level lookup table: build it in a constructor
func (s *Service) Do() { c := NewClient() } // creating a dependency inside a method
prometheus.MustRegister(c)            // global registry, and a panic
```

Allowed package-level variables: `Err…` sentinels, and build info set by the linker
(`Version`, `Commit`, `BuildDate`, `GoVersion` in `main`, marked
`//nolint:gochecknoglobals // written by the linker at build time`).

---

## 10. Errors and Logging

### Errors (MUST)
- **Wrap with `%w`** and context, prefixed with the package:
  `fmt.Errorf("iplist: fetch %s: %w", redactedURL, err)`.
- **Sentinels** (`var ErrEmptyList = errors.New("iplist: no entries")`) for conditions
  callers branch on; **custom types** (`*config.FieldError{Path, Line, Problem}`,
  `*util.DependencyError`) when callers need data. Both work with `errors.Is`/`errors.As`.
- **Never swallow** an error: handle it, return it, or log it with the reason it is safe to
  continue. `_ = f()` needs a `//nolint` with explanation.
- **Log once**, at the boundary that handles the error (reloader, refresher, handler,
  `main`); lower layers return, they do not log and return.
- Error strings: lowercase, no trailing punctuation.
- **No panic.** Startup errors are returned to `main`, which exits 1.

### Logging
- `zerolog.Logger` is created in the composition root and injected; every component gets
  `log.With().Str("component", name).Logger()` (plus `list`, `source`, `policy` where it
  applies).
- Log with context fields, not formatted strings:
  `.Str("list", name).Err(err).Msg("list source failed")`.
- Levels: `debug` for per-request detail beyond the decision log and per-step reload
  detail, `info` for lifecycle (start, listeners, reload applied) and decision lines,
  `warn` for recovered problems (source failed and last good kept, restart required,
  unknown city name, untrusted peer), `error` for failures that need attention (reload
  failed, recovered panic).
- Never log secrets: no admin token, list headers, header values from requests, URL
  userinfo or query strings. Client IPs follow `log.ip`.

---

## 11. Security

- Secrets: env vars via `${VAR}`; never in committed files, never logged.
- Input validation at the boundary: config load (field paths), peer and client IP in
  `api` (section 7), `/check` and `/decide` bodies (size, JSON, fields).
- Only peers in `trusted_proxies` may ask for decisions on `/verify` or name the client
  there; on `/decide` only a configured client token may (stored as its SHA-256).
- The admin listener defaults to `127.0.0.1:9090`; exposing it needs `admin.token`
  (README says so). Debug endpoints are never on the public listener.
- HTTP servers: read/write/idle timeouts from `server`, `MaxHeaderBytes` 32 KiB.
- Outgoing HTTP (URL lists): certificates always verified, timeouts, size limits, limited
  redirects without HTTPS→HTTP downgrade.
- Regexes are RE2 (linear time); no user input is compiled at request time.
- Dependencies: Renovate (section 14) and `govulncheck` in CI and in the pre-commit
  script. GitHub's vulnerability alerts stay enabled; Renovate's `vulnerabilityAlerts`
  reads them (no Dependabot).

---

## 12. Code Style

### Formatting and limits (MUST, enforced by golangci-lint)
- gofumpt + goimports, import groups: stdlib, third-party, project (local prefix
  `github.com/dombyte/gatekeeper`).
- Line length ≤ 100 (tab width 4), function length ≤ 40 lines and ≤ 40 statements,
  cyclomatic complexity < 8, ≤ 5 parameters (use a struct beyond that).
- No magic numbers outside constants.
- Linters (`.golangci.yml`, golangci-lint v2): revive (exported, package-comments,
  function-length 40/40, argument-limit 5, error-strings, var-naming, indent-error-flow,
  unreachable-code, redefines-builtin-id), staticcheck, govet, unused, errcheck (type
  assertions + blank), errorlint, gosec, gocyclo (min-complexity 7), dupl (100), mnd, lll
  (100), misspell, unconvert, perfsprint, whitespace, importas, goprintffuncname,
  ineffassign, wastedassign, durationcheck, makezero, tparallel, copyloopvar, intrange,
  bodyclose, gochecknoglobals, forbidigo (`panic`), nolintlint (explanation + specific).
  Tests are excluded from revive, dupl, errcheck, gosec, lll, gochecknoglobals,
  forbidigo, mnd.

### Naming

| Element | Convention | Example |
|---|---|---|
| Packages | lowercase, singular, compound allowed, never plural | `iplist`, `geoip` |
| Files | lowercase, underscores | `compile_geo.go`, `policy_test.go` |
| Exported | PascalCase | `NewURLSource`, `Snapshot` |
| Unexported | camelCase | `matchHeader`, `parseLine` |
| Receivers | one letter, consistent per type | `s *Snapshot`, `r *Reloader` |
| Acronyms | stdlib style | `IP`, `URL`, `ASN`, `clientIP` |
| Errors | `Err…` sentinels, `…Error` types | `ErrEmptyList`, `FieldError` |
| Functions | verb + noun | `buildTable`, `parseLine` |

### Documentation
- Package doc and doc comments on exported types: MUST. On exported functions: SHOULD.
- Doc comments start with the name and are brief; full sentences allowed.
- Inline comments explain **why**, not what (unless the what is non-obvious).

---

## 13. Testing

- stdlib `testing` + testify (`require` for preconditions, `assert` for checks) + mockery.
- Every interface has a mockery mock, generated into `<pkg>/mocks` from `.mockery.yaml`;
  mocks are never hand-edited and CI fails if they drift.
- Table-driven tests with named cases; `t.Parallel()` where there is no shared state.
- Unit tests use no network, no real clock and no sleeps: `httptest` servers for URL
  sources, a fake `Clock`, mocks, `t.TempDir()` for files. GeoIP tests use small MaxMind
  DB files written by `geoip/geoiptest` (mmdbwriter, used by tests only), never a real
  GeoLite2 file.
- Security behaviour has explicit regression tests: every case in section 7 "Request
  handling" (spoofed `X-Forwarded-For`, untrusted peer, only trusted proxies, missing or
  unparsable client IP, unknown and malformed policy names (also a rule name), forwarded host/URI/method
  ignored), `/decide` (no, wrong or hashed token is 401 without a decision, a policy the
  client may not ask for and a broken body are denies), the removed configuration keys
  failing to load, a failed list or reload
  keeping the old snapshot, an empty config denying everything. `test/proxy/run.sh`
  covers path tricks through each proxy (encoded traversal, dot segments, `//`) and the
  deny catch-all.
- Hot path (MUST): `policy` has a test that `Snapshot.Evaluate` allocates nothing
  (`testing.AllocsPerRun` = 0) for every matcher type, and benchmarks with 100 policies and
  a 1 M-entry list (`BenchmarkEvaluate`); `api` has `BenchmarkVerify` for the whole
  handler. A change that slows them noticeably needs a reason in the PR.
- `internal/app` has a startup test (example config, temp dir, fake clock) and a reload
  test (edit files, trigger, compare snapshots).
- End-to-end (`test/e2e`, build tag `e2e`, `make e2e`): builds the binary with `-race`,
  starts real processes on loopback ports and checks them over HTTP: every decision
  path, the untrusted peer (connecting from 127.0.0.2), admin
  endpoints and token, metrics, the decision log without secrets, hot reload of config,
  lists and GeoIP (including invalid edits keeping the state), the remote list over
  HTTPS with its cache, startup failures, SIGTERM and the CLI exit codes. Real clock
  and network are allowed here, with bounded waits (`require.Eventually`), never
  sleeps. `test/proxy/run.sh` checks the same through nginx, Traefik and Caddy. A
  user-visible behaviour change updates these tests. `make e2e` writes
  `docs/e2e/README.md`; commit it when the set of tests or their results changed, not for
  new timings alone.
- Behind real proxies (`make e2e-proxy`): needs Docker, runs on the maintainer's host and
  not in CI. It checks first, benchmarks only when every check passed, and writes
  `docs/e2e-proxy` (section 14 says when to run it).
- Both benchmarks pin the servers to a quarter of the CPUs and the load generator to
  another quarter (`SERVER_CPUS`/`LOAD_CPUS` override), leaving half to the host.
- Benchmarks beyond the hot path: `scripts/bench.sh` (section 2) measures throughput,
  response times (open and closed loop, coordinated omission corrected), CPU and memory
  per request, the decision log, reloads under load and the GC setting, and
  regenerates `docs/benchmarks` (raw JSON, SVG charts, README). Rerun it
  for a change that can move these numbers and commit the result with the change.
- Tests run with `-race` locally and in CI.
- New code comes with tests; bug fixes come with a regression test (failing first).
- Coverage (SHOULD): ≥ 70 % per package with logic, ≥ 80 % for packages with ≥ 5
  functions of complexity ≥ 5 (`policy`, `api`, `config`, `iplist`); pure wiring (`cmd`,
  `app`) is covered by the startup test instead.
- Own data structures instead of a library (MUST): 100 % statement coverage of their
  package, plus a randomized comparison with a reference implementation (`geoip`: the
  range table against `bart.Table`, `TestTable_MatchesBart`).

---

## 14. CI, Releases and Dependency Updates

| File | Must do |
|---|---|
| `.golangci.yml` | v2 config, linters from section 12, formatters gofumpt + goimports |
| `scripts/pre-commit.sh` | check-only (never rewrites or stages): fmt diff, lint, deadcode, govulncheck, build, `go test -race` |
| `Makefile` | `build` (ldflags build info), `check` (runs the script), `clean`, `run` |
| `.github/workflows/checks.yml` | on push to main, PRs and `workflow_call`: tidy check, build, race tests, deadcode, govulncheck, mock drift, golangci-lint, and the `e2e` job (`make e2e`; no Docker); a `gate` job skips them on a push to main that is a PR's merge commit (15.5); `concurrency` cancels superseded PR runs only |
| `.github/workflows/release.yml` | on `vX.Y.Z` / `vX.Y.Z-*` tags: a `guard` job verifies the exact tag format and that the tag is on `main`, then reuses `checks.yml` (granted `pull-requests: read` for the gate); `concurrency` runs one release per tag, never cancelled |
| `.goreleaser.yaml` | `go mod verify` only (never rewrites), `-trimpath`, reproducible (`CommitDate`), `goamd64: v1`, grouped changelog, archives, multi-arch image to ghcr.io |
| `Dockerfile` / `Dockerfile.goreleaser` | `scratch` runtime with CA certs + tzdata, pinned base images, user 65532, `/etc/gatekeeper` (config) and `/var/lib/gatekeeper` (cache, owned by 65532) as the expected mounts, `HEALTHCHECK` with `gatekeeper healthcheck` |
| `.dockerignore`, `.gitignore` | never send or commit local config, data, logs or build output |
| `renovate.json` | fitted to the project (below), semantic commits, grouped by manager |

### Releases
- CI does not test the proxy setups or build `Dockerfile`: run `make e2e-proxy` on the host
  before tagging, and after changes to `Dockerfile`, `test/proxy/` or behaviour the
  proxies see (status codes, headers, endpoints).
- SemVer tags `vX.Y.Z` without leading zeros, pre-releases `vX.Y.Z-alphaN`, `-betaN`,
  `-rcN`; tags only on commits on `main`. Other tags fail the guard job.
- The changelog is built from commit subjects (section 15.2); pre-releases compare against
  the last stable tag.
- Images: `vX.Y.Z` always; `vX.Y`, `vX`, `latest` only for stable releases.
- Build info (`Version`, `Commit`, `BuildDate`, `GoVersion`) is set via ldflags and shown
  by the `version` subcommand, in the startup log and in `gatekeeper_build_info`.

### Renovate
Renovate is the only dependency updater (no Dependabot). Its config is written for this
project:
- `enabledManagers` lists exactly the ecosystems gatekeeper has: `gomod` (incl. the Go
  tools), `dockerfile`, `docker-compose`, `github-actions`, plus `custom.regex` for the
  regex manager below.
- Every pinned version in the repo is tracked. Versions no built-in manager sees get a
  `customManagers` regex; today the `version:` of the golangci-lint action in CI and of
  the goreleaser action in the release.
- Updates that need manual work (Go module majors = new module path, golangci-lint and
  goreleaser majors = config migration) are disabled with a `description` saying why; so
  is the project's own image at `:latest` in `example/docker-compose.yaml`.
- Text that only describes a pinning pattern must not match a regex manager.
- **Auto-merge:** Renovate proposes a version only once it is 3 days old
  (`minimumReleaseAge`; security updates at once) and merges minor, patch and digest
  updates itself with a merge commit once the required checks pass, only between 00:00
  and 06:00 Europe/Berlin (`automergeSchedule`, `platformAutomerge: false`). Majors and
  lock file maintenance stay manual PRs. Releases are tagged by hand.
- A change that adds a new pinned version extends `renovate.json` in the same change.

---

## 15. Git Workflow

### 15.1 Branches
- Changes go through a PR from a `type/description` branch (`feat/…`, `fix/…`, `docs/…`,
  `refactor/…`, `chore/…`). The maintainer MAY commit or merge directly into `main`
  (ruleset bypass, 15.5) after `make check` passes; CI then runs on the pushed commit.
  Bots such as Renovate always need a PR with green checks.
- Merge: regular merge by default; squash or rebase only with user confirmation.
- Only rewrite history that is not on any remote.

### 15.2 Commits (MUST)
[Conventional Commits](https://www.conventionalcommits.org):

```
<type>[(<scope>)][!]: <imperative, lowercase subject>
```

| Type | Use for | Changelog group |
|---|---|---|
| `feat` | new or changed user-visible behaviour | Features |
| `fix` | bug fixes, incl. security hardening | Bug fixes |
| `perf` | performance improvements | Performance |
| `refactor` | restructuring without behaviour change | Refactoring |
| `docs` | README, AGENTS.md, comment-only changes | Documentation |
| `chore`, `build`, `ci`, `test`, `style` | tooling, CI, tests, formatting | Maintenance |
| `<type>(deps)` | dependency and toolchain bumps | Dependencies |

- `!` before the colon marks a breaking change for users upgrading (config keys, matcher
  semantics, endpoints, metric names, CLI flags, exit codes); a `BREAKING CHANGE:` footer
  alone is not enough (the changelog reads only the subject).
- Subject: imperative, lowercase first word, no trailing period, ≤ 72 characters.
- Merge commits keep git's default message.
- **No AI signatures**: no `Co-Authored-By:` AI trailer, no "generated by" line, in
  commits, PR descriptions or release notes.

Scopes used in gatekeeper:

`config`, `policy`, `iplist`, `geoip`, `api`, `metrics`, `watch`, `logging`, `cli`,
`release`, `ci`, `deps`

```
feat(policy): add the asn matcher
fix(api): take the client ip from the rightmost untrusted entry
perf(iplist): build tables with insert instead of insert persist
feat(config)!: replace precedence with first-match rules
```

### 15.3 Review
- The required CI checks MUST be green before a PR is merged. No approval is required
  while the maintainer is the only reviewer; Renovate merges its own non-major PRs
  (section 14).

### 15.4 Batching
Several small changes MAY share one PR, so they cost one review and few CI runs while each
change keeps its own branch and merge commit:

1. Create one batch branch from `main` (e.g. `refactor/migration-backlog`).
2. Each change gets its own local `type/description` branch cut from the batch branch. Run
   `make check` before merging it back with `git merge --no-ff`. These branches are never
   pushed.
3. Push the batch branch once, when every change is merged; open one PR and merge it
   (regular merge) once CI is green.

### 15.5 Branch protection (MUST)
`main` is protected by two repository rulesets (not classic branch protection):

- "main: signed commits": every commit signed; no bypass, not even for the admin.
- "main: required checks": the `checks.yml` jobs `Gate`, `golangci-lint`,
  `Build, test, deadcode, govulncheck` and `End-to-end` must pass, with "branches must be up
  to date" on.
  Bypass: only the Repository admin role, mode "always". Bots (Renovate) and other
  contributors are never on the bypass list.
- Renaming one of these jobs means updating the ruleset in the same change, or every PR
  waits for a check that never reports.
- `checks.yml` runs on every PR, every direct push to `main` and every release tag, but not
  again on the merge commit of a PR: a `gate` job asks the API
  (`repos/{repo}/commits/{sha}/pulls`) whether the pushed commit is a PR's
  `merge_commit_sha`; if so the other jobs are skipped, and if the API call fails they
  run. This is safe only because "up to date" is on.

---

## 16. Review Criteria and Checklists

**Blocker (reject):**
- Does not build, tests fail, lint or format findings, gosec findings
- Global state, panic, concrete types where an interface belongs, dependency created inside
  a method
- Swallowed errors
- A path that allows a request when something failed (fail open)
- An allocation or lock in `Snapshot.Evaluate`
- New code without tests, drifted mocks
- AI signatures in commits or PRs; non-conventional commit subjects
- Secrets in code, config, `example/` or logs

**Must fix:**
- Violated size limits (enforced by lint anyway)
- Missing package/type docs
- Breaking change without `!`
- A rule in this file that no longer matches the code

**Should fix:**
- Duplication, deep nesting (> 4 levels), unclear names, missing function docs, coverage
  below the target in section 13

### New feature
```
[ ] Branch feat/…; Conventional Commit subjects, no AI signatures
[ ] Dependencies injected as consumer-declared interfaces; wired only in the composition root
[ ] Required deps validated in the constructor; no optional components
[ ] No global state, no panic, errors wrapped with %w and context
[ ] Fails closed; reload stays all-or-nothing
[ ] Logger injected and scoped with component; no secrets, IPs per log.ip
[ ] Goroutines owned and awaited; Clock injected for waiting loops; outgoing calls bounded
[ ] Size limits: lines ≤ 100, functions ≤ 40, gocyclo < 8, ≤ 5 params
[ ] Package/type docs; AGENTS.md updated (structure, dependency direction, behaviour, decisions)
[ ] example/ and README updated for new options; metrics table updated
[ ] mockery mocks regenerated; tests incl. -race; zero-alloc test and benchmarks still pass
[ ] make check passes
```

### Bug fix
```
[ ] Reproduce with a failing test first
[ ] Fix the root cause, not the symptom
[ ] Error wrapped with context; logged once at the handling boundary
[ ] Regression test passes with -race
[ ] Branch fix/…; commit fix(scope): …
[ ] make check passes
```

### Adding a matcher
1. Config: the key in `config.Condition`, its validation (non-empty values, format,
   required GeoIP database) with field paths in `validate_condition.go`, and a commented
   example in `example/policies/policies.yaml`.
2. `policy`: a `kind…` constant and its `case` in `node.match` (`match.go`), and the
   compile step in `compile.go`/`compile_geo.go` that prepares everything (parsing,
   lookups, sets); `match` reads only the node and the evaluation context and allocates
   nothing.
3. Tests: validation errors, a match/no-match case in `policy_test.go`, the zero-alloc
   test (`TestEvaluate_NoAllocations`), a case in the benchmark.
4. Section 7 (conditions list) and README.

### Adding a list source type
1. Config: the key in `config.ListSource`, exactly one source key per entry, validation.
2. `iplist`: load or fetch it (size limit, errors with context) and dispatch to it in
   `Registry.source`; a remote type gets a refresher, the cache and conditional requests
   like `url`.
3. `app`: map it in `listSpecs`. Nothing else may reference the new type.
4. Section 7, `example/policies/lists.yaml`, README; tests with `httptest`/`t.TempDir()`.

---

## 17. Migration Backlog

Known gaps between the code and the rules above, in suggested order. Each item is its own
`refactor/…` or `fix/…` branch; update this list when an item is done.

1. Repository rulesets (section 15.5): create them with the job names of `checks.yml`.
