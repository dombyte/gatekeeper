#!/bin/bash
# End-to-end test of gatekeeper behind nginx, Traefik and Caddy (compose.yaml), and with
# --bench the reverse proxy benchmark (docs/benchmarks section "Through nginx, Traefik
# and Caddy").
#
#   test/proxy/run.sh [--bench OUT.json] [--duration 10s] [--warmup 2s] [--keep]
#
# Exit code 0 when every check passed. --keep leaves the containers running.

set -euo pipefail

BENCH_FILE="" DUR=10s WARM=2s KEEP=0
while [ $# -gt 0 ]; do
    case "$1" in
        --bench) BENCH_FILE="$(realpath -m "$2")"; shift ;;
        --duration) DUR="$2"; shift ;;
        --warmup) WARM="$2"; shift ;;
        --keep) KEEP=1 ;;
        *) echo "usage: $0 [--bench OUT.json] [--duration D] [--warmup D] [--keep]" >&2; exit 2 ;;
    esac
    shift
done
cd "$(dirname "$0")"

CPUS=$(nproc --all)
HALF=$((CPUS / 2))
export SERVER_CPUS=${SERVER_CPUS:-0-$((HALF - 1))}
export LOAD_CPUS=${LOAD_CPUS:-$HALF-$((CPUS - 1))}
export NGINX_PORT=${NGINX_PORT:-18081} TRAEFIK_PORT=${TRAEFIK_PORT:-18082}
export CADDY_PORT=${CADDY_PORT:-18083}
export BENCH_UID BENCH_GID
BENCH_UID=$(id -u)
BENCH_GID=$(id -g)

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

if [ "$FAILED" != 0 ]; then
    echo "end-to-end checks FAILED"
    docker compose logs gatekeeper | tail -20
    exit 1
fi
echo "end-to-end checks passed"

if [ -n "$BENCH_FILE" ]; then
    echo "== proxy benchmark (load generator on CPUs $LOAD_CPUS)"
    mkdir -p bin "$(dirname "$BENCH_FILE")"
    (cd ../.. && CGO_ENABLED=0 go build -o test/proxy/bin/bench ./test/bench)
    export BENCH_OUT
    BENCH_OUT=$(cd "$(dirname "$BENCH_FILE")" && pwd)
    docker compose run --rm bench proxy -out "/out/$(basename "$BENCH_FILE")" \
        -duration "$DUR" -warmup "$WARM" -label "Docker $(docker version -f '{{.Server.Version}}')"
fi
