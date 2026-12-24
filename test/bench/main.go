// Command bench generates benchmark data for gatekeeper, drives load against a running
// instance and turns the results into a report with charts.
//
//	bench gen    -dir DIR                 config, 1 M-entry list, GeoIP files, scenarios
//	bench suite  -scenarios FILE -out F   direct HTTP benchmark of /verify
//	bench proxy  -out F                   through nginx, Traefik and Caddy (test/proxy)
//	bench report -dir DIR                 charts (SVG) and README.md from the results
//	bench proxy-report -dir DIR           the same for a proxy run
//	bench e2e-report -out F               README of "go test -json" output read from stdin
//
// The load generator speaks HTTP/1.1 over keep-alive connections with pre-built requests
// and a minimal response parser, so it costs far less CPU per request than the server
// it measures. scripts/bench.sh and test/proxy/run.sh run it in the documented way.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bench gen|suite|proxy|report|proxy-report|e2e-report [flags]")
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "gen":
		err = runGen(args)
	case "suite":
		err = runSuite(args)
	case "proxy":
		err = runProxy(args)
	case "report":
		err = runReport(args)
	case "proxy-report":
		err = runProxyReport(args)
	case "e2e-report":
		err = runE2EReport(args)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
