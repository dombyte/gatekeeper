#!/bin/bash
# Full benchmark: Go micro-benchmarks, the HTTP suite against a running gatekeeper
# (throughput, response times, decision paths, decision log, reloads, GC setting), the
# reverse proxy comparison in Docker, and the report with charts.
#
#   scripts/bench.sh [--quick] [--no-proxy] [--out DIR]
#
# SERVER_CPUS / LOAD_CPUS (taskset lists) pin the server and the load generator to
# separate CPUs; the default splits the machine in two halves. Results, charts and the
# report go to docs/benchmarks unless --out is given.

set -euo pipefail
cd "$(dirname "$0")/.."

OUT=docs/benchmarks
QUICK=0
PROXY=1
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) QUICK=1 ;;
        --no-proxy) PROXY=0 ;;
        --out) OUT="$2"; shift ;;
        *) echo "usage: $0 [--quick] [--no-proxy] [--out DIR]" >&2; exit 2 ;;
    esac
    shift
done

command -v taskset >/dev/null || { echo "taskset (util-linux) is required" >&2; exit 1; }
CPUS=$(nproc --all)
HALF=$((CPUS / 2))
SERVER_CPUS=${SERVER_CPUS:-0-$((HALF - 1))}
LOAD_CPUS=${LOAD_CPUS:-$HALF-$((CPUS - 1))}

# The Go release from go.mod, as CI and make check use.
GOTOOLCHAIN="go$(awk '$1 == "go" { print $2; exit }' go.mod)"
export GOTOOLCHAIN

if [ "$QUICK" = 1 ]; then
    DUR=3s WARM=1s COUNT=1 BENCHTIME=300ms CONNS=1,4,16,64,256
else
    DUR=10s WARM=2s COUNT=5 BENCHTIME=1s CONNS=1,2,4,8,16,32,64,128,256,512
fi

mkdir -p "$OUT"
WORK=$(mktemp -d)
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== build (server CPUs $SERVER_CPUS, load CPUs $LOAD_CPUS, $(go version))"
make build >/dev/null
go build -o "$WORK/bench" ./test/bench
"$WORK/bench" gen -dir "$WORK/data"
CONFIG="$WORK/data/config.yaml"

echo "== go micro-benchmarks (-count $COUNT)"
taskset -c "$SERVER_CPUS" go test -run '^$' -bench . -benchmem -count "$COUNT" \
    -benchtime "$BENCHTIME" ./internal/... | tee "$OUT/gobench.txt" | grep -E '^(Benchmark|ok|pkg)'

# start_server ENV...: starts gatekeeper pinned to SERVER_CPUS and waits for /health;
# the startup time in seconds goes to $WORK/startup.
start_server() {
    local t0 t1
    t0=$(date +%s.%N)
    env "$@" taskset -c "$SERVER_CPUS" ./gatekeeper serve -c "$CONFIG" \
        >>"$WORK/server.log" 2>&1 &
    SERVER_PID=$!
    until ./gatekeeper healthcheck -c "$CONFIG" 2>/dev/null; do
        kill -0 "$SERVER_PID" 2>/dev/null || { cat "$WORK/server.log" >&2; exit 1; }
        sleep 0.02
    done
    t1=$(date +%s.%N)
    awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", b - a }' >"$WORK/startup"
}

stop_server() {
    kill "$SERVER_PID"
    wait "$SERVER_PID" || true
    SERVER_PID=""
}

suite() {
    taskset -c "$LOAD_CPUS" "$WORK/bench" suite -scenarios "$WORK/data/scenarios.json" \
        -config "$CONFIG" -duration "$DUR" -warmup "$WARM" -conns "$CONNS" \
        -server-cpus "$SERVER_CPUS" -load-cpus "$LOAD_CPUS" "$@"
}

echo "== HTTP suite"
start_server
STARTUP=$(cat "$WORK/startup")
echo "startup: ${STARTUP}s"
suite -startup "$STARTUP" -out "$OUT/results.json"
stop_server

echo "== HTTP suite, fixed rates with GOGC=400"
start_server GOGC=400
suite -steps rates -baseline "$OUT/results.json" -server-env GOGC=400 -out "$OUT/gc.json"
stop_server

if [ "$PROXY" = 1 ]; then
    echo "== reverse proxies (Docker)"
    test/proxy/run.sh --bench "$OUT/proxy.json" --duration "$DUR" --warmup "$WARM"
fi

echo "== report"
"$WORK/bench" report -dir "$OUT"
echo "done: $OUT/README.md"
