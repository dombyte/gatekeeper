# Agent Documentation

The rules for working on gatekeeper. Behaviour and configuration are documented in
[README.md](README.md), [`example/`](example/) and the tests; this file holds what every
change has to respect. When code and this file disagree, fix one of them in the same change.

**MUST** = blocker if violated, **SHOULD** = fix unless there is a written reason.

## Overview

gatekeeper is a forward-auth decision service. A reverse proxy asks `/verify/<policy>` for
every request; gatekeeper allows or denies from the client IP, IP lists, GeoIP, headers and
the time. Programs without forward auth ask `POST /decide/<policy>` with a client token. It
is one long-running binary with a public and an admin listener.

- **Fail closed:** anything that cannot be decided safely is a deny; a configuration or list
  that cannot be loaded completely is never applied.
- **Hot path:** every proxied request is evaluated. A decision MUST NOT allocate or lock.
- **One author:** code reads as if one person wrote it. Small interfaces, one responsibility
  per package, no abstraction before a second real use, explicit over clever.

## Commands

```bash
make check                                  # fmt diff, lint, deadcode, govulncheck, build, tests
golangci-lint fmt --config .golangci.yml    # gofumpt + goimports
go test -race ./...                         # unit tests, as in CI
go test -run '^$' -bench . -benchmem ./internal/policy/ ./internal/api/   # hot path
make e2e                                    # end-to-end tests of the binary → docs/e2e
make bench                                  # benchmark without Docker → docs/benchmarks
make e2e-proxy                              # nginx, Traefik, Caddy (Docker) → docs/e2e-proxy
go tool mockery                             # regenerate mocks (.mockery.yaml)
make build                                  # ./gatekeeper with version info
./gatekeeper serve|validate|check|healthcheck|token|version
```

Go is the `go` directive in `go.mod`; CI and `scripts/pre-commit.sh` use exactly that
release (a distro build makes govulncheck skip the standard library). Raise it when a patch
release fixes a standard-library vulnerability. Go tools are `tool` directives (`go tool
<name>`); golangci-lint and goreleaser versions are pinned in the workflows, golangci-lint
not as a Go tool because it would upgrade the application's dependencies.

## Layout

```
cmd/gatekeeper/   cobra commands, signals, shutdown deadline, exit codes, build info
internal/app/     composition root, reloader (single writer of the state), lifecycle
internal/config/  strict YAML loading, ${VAR} expansion, validation with field paths
internal/policy/  compiles config, lists and GeoIP into an immutable Snapshot; Evaluate
internal/iplist/  list parser, file and URL sources, disk cache, refreshers
internal/geoip/   MaxMind DB files → sorted range tables; geoiptest writes test databases
internal/api/     public and admin handlers, deny pages, decision log
internal/metrics/ own Prometheus registry and collectors
internal/watch/   directory watcher with debounce
internal/logging/ zerolog setup, rotation
internal/util/    RequireAll, Clock, country codes, IP parsing; clocktest
example/          complete configuration, kept valid by a test
test/             e2e, benchmarks and proxy setups that run the binary from the outside
docs/             generated reports, never edited by hand
```

All project code lives in `internal/`. `pkg/` only for code meant for other modules.

## Architecture (MUST)

Dependencies flow down only: `cmd → app`, which wires `api → policy` and the data
packages `iplist` and `geoip`.

- Only `internal/app` names concrete types and wires them. Nothing
  imports `cmd` or `internal/app`.
- Dependencies are injected through the constructor as small interfaces declared by the
  consumer (`util.Clock` is the one shared interface). All are required and checked with
  `util.RequireAll`; a missing one fails startup. Missing data (no GeoIP entry) is
  `ok == false`. Functional options only for optional settings.
- `config` is imported by `app` and, as a deliberate deviation, by `policy` (rule types).
  Every other package declares its own `Settings`. `api` imports neither `iplist`, `geoip`
  nor `config`; `policy` receives list tables as data and never loads anything.
- No global state (only `Err…` sentinels and linker-set build info), no dependency created
  inside a method, no `prometheus.DefaultRegisterer`, no `panic`. `os.Exit` only in `main`.

## State and reload (MUST)

- The state (`*api.State`: compiled policy, settings, clients) is immutable, held in one
  `atomic.Pointer` and written only by the reloader goroutine. A request keeps the state it
  loaded until it ends.
- A reload builds everything and swaps once, or changes nothing. A failed reload keeps the
  last good state, is logged once and counted; a rejected configuration stays reported while
  list and GeoIP changes still reach the running one.
- Restart-only settings (`version`, `server`, `admin`, `log` except `ip` and `decisions`)
  keep their running values and are reported.
- A list is never applied empty or partial: a failed source, or a file that had entries and
  now reads empty, keeps the last good table.
- GeoIP files are read into memory, never mapped (an updater rewriting one in place would
  crash the process).
- Every goroutine has an owner that waits for it (`errgroup`). Waiting loops use the injected
  `util.Clock`. Every outgoing call has a timeout.

## Errors and logging

- Wrap with `%w` and a package prefix; sentinels for branching, types when callers need data.
  Never swallow; `_ = f()` needs a `//nolint` with a reason. Log once, where the error is
  handled.
- `zerolog.Logger` is injected and scoped with `component`; log fields, not formatted strings.
  Warnings about single requests are sampled.
- Never log secrets: tokens, list headers, request header values, URL userinfo, queries or
  key-like path segments. Client IPs follow `log.ip`.

## Security (MUST)

- Deny with `deny_status`, never 5xx, also after a recovered panic. Deny responses name no
  policy or rule.
- `/verify` answers only peers in `trusted_proxies`; the client IP is the rightmost untrusted
  address of the client IP header. Forwarded host, URI and method headers are never read.
- `/decide` needs a client token; only its SHA-256 is configured.
- The admin listener defaults to loopback. Without a token it refuses host names with dots
  (DNS rebinding); cross-origin browser POSTs are always refused.
- Remote lists: HTTPS only, verified certificates, size limit, no downgrade redirects, source
  headers never sent to another host.
- CIDRs with host bits set and null configuration values are errors, not widened or dropped.
- Secrets come from `${VAR}`, never from committed files. `/debug/state` shows none: no
  tokens or token hashes, header values or URL credentials.

## Style

Enforced by `.golangci.yml`: lines ≤ 100, functions ≤ 40 lines and statements, cyclomatic
complexity < 8, no magic numbers. At most 5 parameters. Package and exported type docs are
required. Comments explain why. Package names are singular and lowercase; acronyms follow the
standard library (`IP`, `URL`, `ASN`).

## Testing

- stdlib `testing`, testify, mockery (mocks are generated, never edited; CI checks drift).
  Table-driven, `t.Parallel()` where safe.
- Unit tests use no network, real clock or sleeps (`httptest`, `clocktest`, `t.TempDir()`).
- New code comes with tests; a bug fix starts with a failing test. Coverage SHOULD be ≥ 70 %
  per package with logic, ≥ 80 % for `policy`, `api`, `config`, `iplist`.
- Security behaviour (client IP handling, unknown policies, tokens, failed reloads, empty
  configuration) has regression tests.
- `policy` tests that `Evaluate` allocates nothing for every matcher. A change that slows the
  hot path needs a reason; rerun `make bench` and commit the result.
- Own data structures need full statement coverage and a randomized comparison with a
  reference (`TestTable_MatchesBart`).
- A user-visible change updates `test/e2e`. Run `make e2e-proxy` before a release and after
  changes to `Dockerfile`, `test/proxy/`, status codes, headers or endpoints; CI does not.

## Adding things

- **Matcher:** key in `config.Condition` with validation; kind and `case` in `node.match`,
  compile step in `policy` (`match` allocates nothing); validation, match, zero-alloc and
  benchmark tests; `example/policies/policies.yaml` and README.
- **List source type:** key in `config.ListSource`; load it in `iplist` (size limit; remote
  ones get refresher, cache and conditional requests); map it in `listSpecs`;
  `example/policies/lists.yaml` and README.
- **Option, endpoint or metric:** `example/` and README in the same change.

## Git, CI and releases

- Branches `type/description` with a PR and green checks. The maintainer MAY push to `main`
  after `make check`. Regular merges; rewrite only unpushed history.
- [Conventional Commits](https://www.conventionalcommits.org): `type(scope): subject`,
  imperative, lowercase, ≤ 72 characters. `!` marks a breaking change for users. Dependency
  bumps use `<type>(deps)`. The release changelog is built from the subjects. Scopes:
  `config`, `policy`, `iplist`, `geoip`, `api`, `metrics`, `watch`, `logging`, `cli`,
  `release`, `ci`, `deps`.
- **No AI signatures** in commits, pull requests or release notes.
- Releases: a `vX.Y.Z` tag (or `-alphaN`, `-betaN`, `-rcN`) on `main`; the workflow runs the
  checks, then goreleaser builds archives (linux and darwin) and the multi-arch image.
- `main` has two rulesets: signed commits (no bypass), and the required checks `Gate`,
  `golangci-lint`, `Build, test, deadcode, govulncheck` and `End-to-end` with "up to date"
  required. Renaming a job means updating the ruleset. The `gate` job skips the checks on a
  PR's merge commit, which is only safe with "up to date" on.
- Renovate is the only dependency updater. Every pinned version must be tracked by
  `renovate.json`; extend it in the same change.

## Design decisions

- **The proxy names the policy.** Reading host and path needed headers that cannot be
  authenticated and a second interpretation of the URL. Path tricks are the proxy's to refuse.
- **First match wins, default deny,** no precedence: the order says what wins.
- **Structured matchers, no expression language:** none knows IP ranges, lists or GeoIP, and
  expressions are harder to validate and review.
- **Matchers are tagged structs in a `switch`,** not interface methods: static calls keep the
  evaluation context on the stack.
- **GeoIP in sorted range tables:** networks never overlap, so no trie is needed; a third of
  the memory of `bart.Table`, IPv6 a few nanoseconds slower.
- **Time is read lazily** from the snapshot's clock, only when a `time` matcher runs.
- **Deny pages are rendered once per state** with slots for IP, time and reference, so a deny
  does not allocate and a broken template fails the reload instead of the response.
- **`/denied/<policy>`** exists because nginx `auth_request` drops the response body.
- **Client tokens are stored as plain SHA-256:** they are 128 random bits, and a slow hash
  would make wrong tokens a CPU sink.
- **Own load generator** (`test/bench`): needs only Go and corrects coordinated omission.
- **Standard library router, strict go-yaml, no viper.**

Record decisions that are not obvious from the code here, not in long comments.

## Open

- Create the repository rulesets above.
