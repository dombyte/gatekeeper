package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// ProxyResults is the output of proxy.
type ProxyResults struct {
	Meta  Meta        `json:"meta"`
	Rate  float64     `json:"rate"`
	Conns int         `json:"conns"`
	Cases []ProxyCase `json:"cases"`
}

// ProxyCase is one proxy and one kind of request.
type ProxyCase struct {
	Proxy      string `json:"proxy"`
	Case       string `json:"case"`
	Throughput Result `json:"throughput"`
	Fixed      Result `json:"fixed_rate"`
}

// The request kinds of the proxy benchmark (test/proxy: /open/ has no forward auth,
// /app/ asks gatekeeper; 203.0.113.0/24 is allowed, everything else denied).
var proxyKinds = []struct {
	name, path, ip string
	expect         int
}{
	{"no auth", "/open/index.html", "203.0.113.7", 200},
	{"gatekeeper allows", "/app/index.html", "203.0.113.7", 200},
	{"gatekeeper denies", "/app/index.html", "198.51.100.7", 403},
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	targets := fs.String("targets", "nginx=nginx:80,traefik=traefik:80,caddy=caddy:80",
		"name=host:port of each reverse proxy")
	backend := fs.String("backend", "backend:80", "the backend without any proxy")
	conns := fs.Int("conns", 64, "connections of the throughput run")
	rate := fs.Float64("rate", 5000, "request rate of the latency run")
	dur := fs.Duration("duration", 10*time.Second, "measured time per run")
	warmup := fs.Duration("warmup", 2*time.Second, "warmup per run")
	out := fs.String("out", "proxy.json", "output file")
	var meta Meta
	fs.StringVar(&meta.Label, "label", "", "free text describing the run")
	fs.StringVar(&meta.Gatekeeper, "gatekeeper", "", "version of the gatekeeper under test")
	fs.StringVar(&meta.ServerCPUs, "server-cpus", "", "CPUs the servers are pinned to")
	fs.StringVar(&meta.LoadCPUs, "load-cpus", "", "CPUs the load generator is pinned to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	meta.Date = time.Now().UTC().Format(time.RFC3339)
	meta.CPU, meta.CPUs, meta.Kernel = cpuModel(), hostCPUs(), kernel()
	meta.Duration, meta.Warmup = dur.Seconds(), warmup.Seconds()
	res := ProxyResults{Rate: *rate, Conns: *conns, Meta: meta}
	run := func(proxy, kind, addr string, req []byte, expect int) error {
		if err := check(addr, req, expect); err != nil {
			return fmt.Errorf("%s %s: %w", proxy, kind, err)
		}
		c := ProxyCase{Proxy: proxy, Case: kind}
		var err error
		l := Load{
			Addr: addr, Conns: *conns, Warmup: *warmup, Duration: *dur,
			Requests: [][]byte{req},
		}
		if c.Throughput, err = Run(l); err != nil {
			return err
		}
		l.Conns, l.Rate = 16, *rate
		if c.Fixed, err = Run(l); err != nil {
			return err
		}
		fmt.Printf("%-8s %-18s %8.0f req/s  @%.0f/s: p50 %7.1f µs  p99 %7.1f µs\n", proxy,
			kind, c.Throughput.RPS, *rate, c.Fixed.Latency.P50, c.Fixed.Latency.P99)
		res.Cases = append(res.Cases, c)
		return nil
	}
	direct := encode(Request{
		IP: "203.0.113.7", Host: "app.test", Path: "/index.html",
		Method: "GET",
	}, ModeOriginal)
	if err := run("none", "backend direct", *backend, direct, 200); err != nil {
		return err
	}
	for _, t := range strings.Split(*targets, ",") {
		name, addr, _ := strings.Cut(t, "=")
		for _, k := range proxyKinds {
			req := encode(Request{
				IP: k.ip, Host: "app.test", Path: k.path, Method: "GET",
				Headers: browserHeaders(),
			}, ModeOriginal)
			if err := run(name, k.name, addr, req, k.expect); err != nil {
				return err
			}
		}
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*out, raw, 0o600)
}

// check sends one request and compares the status.
func check(addr string, req []byte, expect int) error {
	c, err := dial(addr)
	if err != nil {
		return err
	}
	defer c.close()
	status, err := c.do(req)
	if err != nil {
		return err
	}
	if status != expect {
		return fmt.Errorf("status %d, want %d", status, expect)
	}
	return nil
}
