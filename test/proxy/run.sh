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
    expect "$1" "$2" 200 GET /app/x 203.0.113.7                    # allowed network
    expect "$1" "$2" 403 GET /app/x 198.51.100.7                   # default deny
    expect "$1" "$2" 403 GET /app/x "203.0.113.7, 198.51.100.7"    # spoofed left entry ignored
    expect "$1" "$2" 200 GET /app/admin/x 203.0.113.7              # admin area, the admin
    expect "$1" "$2" 403 GET /app/admin/x 203.0.113.8              # admin area, others
    expect "$1" "$2" '4*' GET '/app/x/..%2fadmin/x' 203.0.113.8     # encoded traversal
    expect "$1" "$2" '4*' GET '/app/%2e%2e/app/admin' 203.0.113.8   # dot-dot into admin
    expect "$1" "$2" 403 DELETE /app/x 203.0.113.7                 # original method forwarded
    expect "$1" "$2" 200 POST /app/x 203.0.113.7
    expect "$1" "$2" 403 GET /app/x 203.0.113.7 other.test         # original host forwarded
    expect "$1" "$2" 200 GET '/app/x?admin=1' 203.0.113.7          # query ignored
    expect "$1" "$2" '4*' GET '/app/admin./x' 203.0.113.8           # trimmed by Windows
    # Forwarded headers the client sends itself never reach gatekeeper.
    expect "$1" "$2" 403 GET /app/admin/x 203.0.113.8 app.test 'X-Forwarded-Uri: /app/x'
    expect "$1" "$2" 403 DELETE /app/x 203.0.113.7 app.test 'X-Forwarded-Method: GET'
    expect "$1" "$2" 403 GET /app/x 203.0.113.7 other.test 'X-Forwarded-Host: app.test'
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
