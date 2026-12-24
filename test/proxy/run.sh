#!/bin/bash
# End-to-end test and benchmark of gatekeeper behind nginx, Traefik and Caddy
# (compose.yaml): the checks first, then, when all pass, the benchmark and its report.
#
#   test/proxy/run.sh [--quick] [--out DIR] [--keep]
#
# Results go to docs/e2e-proxy unless --out is given. SERVER_CPUS / LOAD_CPUS (cpuset
# lists) pin the servers and the load generator to separate CPUs; the default is a
# quarter of the machine each, which leaves half to the host. --keep leaves the
# containers running. Exit code 0 when every check passed and the report was written.

set -euo pipefail

OUT="" DUR=10s WARM=2s KEEP=0
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) DUR=3s WARM=1s ;;
        --out) OUT="$(realpath -m "$2")"; shift ;;
        --keep) KEEP=1 ;;
        *) echo "usage: $0 [--quick] [--out DIR] [--keep]" >&2; exit 2 ;;
    esac
    shift
done
cd "$(dirname "$0")"
OUT=${OUT:-$(realpath -m ../../docs/e2e-proxy)}

CPUS=$(nproc --all)
[ "$CPUS" -ge 2 ] || { echo "at least 2 CPUs are required" >&2; exit 1; }
QUARTER=$((CPUS / 4 > 0 ? CPUS / 4 : 1))
export SERVER_CPUS=${SERVER_CPUS:-0-$((QUARTER - 1))}
export LOAD_CPUS=${LOAD_CPUS:-$QUARTER-$((2 * QUARTER - 1))}
export NGINX_PORT=${NGINX_PORT:-18081} TRAEFIK_PORT=${TRAEFIK_PORT:-18082}
export CADDY_PORT=${CADDY_PORT:-18083}
export BENCH_UID BENCH_GID BENCH_OUT="$OUT"
BENCH_UID=$(id -u)
BENCH_GID=$(id -g)
# Before the checks rewrite docs/e2e-proxy/checks.txt, which would mark the tree dirty.
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
# Created here: Docker would create a missing mount source as root.
mkdir -p "$OUT" bin

down() {
    if [ "$KEEP" = 0 ]; then
        docker compose --profile bench down -v --remove-orphans >/dev/null 2>&1
    fi
}
trap down EXIT

echo "== docker compose up (servers on CPUs $SERVER_CPUS)"
docker compose up -d --build --wait --quiet-pull nginx traefik caddy

FAILED=0
# expect PROXY PORT WANT METHOD PATH XFF [HOST] [HEADER]: one request through a proxy,
# HEADER an extra request header the client sends.
expect() {
    local name=$1 port=$2 want=$3 method=$4 path=$5 xff=$6 host=${7:-app.test} got
    local extra=(-H "X-Test: 1")
    [ -n "${8:-}" ] && extra=(-H "$8")
    got=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is -X "$method" \
        -H "Host: $host" -H "X-Forwarded-For: $xff" "${extra[@]}" \
        "http://127.0.0.1:$port$path")
    if [[ "$got" == $want ]]; then
        printf '  ok    %-8s %-6s %-31s %-27s %s\n' "$name" "$method" "$host$path" "$xff" "$got"
    else
        printf '  FAIL  %-8s %-6s %-31s %-27s %s, want %s\n' "$name" "$method" "$host$path" \
            "$xff" "$got" "$want"
        FAILED=1
    fi
}

checks() {
echo "== end-to-end checks through each proxy"
for p in "nginx $NGINX_PORT" "traefik $TRAEFIK_PORT" "caddy $CADDY_PORT"; do
    set -- $p
    expect "$1" "$2" 200 GET /open/x 198.51.100.7                  # no forward auth
    expect "$1" "$2" 200 GET /app/x 203.0.113.7                    # policy app: allowed network
    expect "$1" "$2" 403 GET /app/x 198.51.100.7                   # policy app: default deny
    expect "$1" "$2" 403 GET /app/x "203.0.113.7, 198.51.100.7"    # spoofed left entry ignored
    expect "$1" "$2" 200 POST /app/x 203.0.113.7
    expect "$1" "$2" 200 GET /app/admin/x 203.0.113.7              # policy app-admin: the admin
    expect "$1" "$2" 403 GET /app/admin/x 203.0.113.8              # policy app-admin: others
    expect "$1" "$2" 200 GET '/app/x?admin=1' 203.0.113.7          # query ignored
    # The proxy selects the policy: path tricks must still end in app-admin, or be refused.
    expect "$1" "$2" '4*' GET '/app/x/..%2fadmin/x' 203.0.113.8     # encoded traversal
    expect "$1" "$2" '4*' GET '/app/%2e%2e/app/admin/x' 203.0.113.8 # dot-dot into admin
    expect "$1" "$2" '4*' GET '/app//admin/x' 203.0.113.8           # repeated slash
    # The catch-all: hosts and paths without a policy of their own are denied.
    expect "$1" "$2" 403 GET /other 203.0.113.7
    expect "$1" "$2" 403 GET /app/x 203.0.113.7 other.test
    # Forwarded headers the client sends itself select nothing.
    expect "$1" "$2" 403 GET /app/admin/x 203.0.113.8 app.test 'X-Forwarded-Uri: /app/x'
    expect "$1" "$2" 403 GET /app/x 203.0.113.7 other.test 'X-Forwarded-Host: app.test'
done

# page PROXY PORT PATH XFF WANT: the deny page a browser gets (HTML with Accept:
# text/html, through nginx's error_page); WANT is a regex for the body. The client's own
# X-Request-Id must never become the reference.
page() {
    local name=$1 port=$2 path=$3 xff=$4 want=$5 got
    got=$(curl -s -H "Host: app.test" -H "Accept: text/html" -H "X-Forwarded-For: $xff" \
        -H "X-Request-Id: client-chosen" "http://127.0.0.1:$port$path")
    if [[ "$got" =~ $want ]]; then
        printf '  ok    %-8s page   %-31s %s\n' "$name" "app.test$path" "$got"
    else
        printf '  FAIL  %-8s page   %-31s %s, want %s\n' "$name" "app.test$path" "$got" "$want"
        FAILED=1
    fi
}

echo "== deny page through each proxy"
REF='ref=[0-9a-f-]{16,36}</p>$'
for p in "nginx $NGINX_PORT" "traefik $TRAEFIK_PORT" "caddy $CADDY_PORT"; do
    set -- $p
    page "$1" "$2" /app/x 198.51.100.7 "^<h1>Access denied</h1><p>ip=198\.51\.100\.7 $REF"
    page "$1" "$2" /app/admin/x 203.0.113.8 "^<h1>Admins only</h1><p>ip=203\.0\.113\.8 $REF"
    page "$1" "$2" /other 203.0.113.7 "^<h1>Access denied</h1><p>ip=203\.0\.113\.7 $REF"
    page "$1" "$2" /app/x 203.0.113.7 '^ok$'    # allowed: the backend's answer
done

return "$FAILED"
}

if ! checks | tee "$OUT/checks.txt"; then
    echo "end-to-end checks FAILED"
    docker compose logs gatekeeper | tail -20
    exit 1
fi
echo "end-to-end checks passed"

echo "== proxy benchmark (load generator on CPUs $LOAD_CPUS)"
# The Go release from go.mod, as CI and make check use.
GOTOOLCHAIN="go$(awk '$1 == "go" { print $2; exit }' ../../go.mod)"
export GOTOOLCHAIN
(cd ../.. && CGO_ENABLED=0 go build -o test/proxy/bin/bench ./test/bench)
docker compose run --rm bench proxy -out /out/proxy.json -duration "$DUR" -warmup "$WARM" \
    -label "Docker $(docker version -f '{{.Server.Version}}')" \
    -gatekeeper "$VERSION" \
    -server-cpus "$SERVER_CPUS" -load-cpus "$LOAD_CPUS"
bin/bench proxy-report -dir "$OUT"
echo "done: $OUT/README.md"
