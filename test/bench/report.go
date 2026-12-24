package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// runReport writes the charts and README.md of a results directory: results.json
// (suite), and when present gc.json (suite) and gobench.txt (go test -bench output).
func runReport(args []string) error {
	fl := flag.NewFlagSet("report", flag.ExitOnError)
	dir := fl.String("dir", "docs/benchmarks", "results directory")
	if err := fl.Parse(args); err != nil {
		return err
	}
	var res Results
	if err := readJSON(filepath.Join(*dir, "results.json"), &res); err != nil {
		return err
	}
	var gc *Results
	var g Results
	switch err := readJSON(filepath.Join(*dir, "gc.json"), &g); {
	case err == nil:
		gc = &g
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	gobench, err := parseGoBench(filepath.Join(*dir, "gobench.txt"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	charts := map[string]string{
		"throughput.svg":       throughputChart(&res),
		"latency-conns.svg":    latencyConnsChart(&res),
		"latency-spectrum.svg": spectrumChart(&res),
		"scenarios.svg":        scenarioChart(&res),
	}
	if res.Reload != nil {
		charts["reload.svg"] = reloadChart(res.Reload)
	}
	if len(gobench) > 0 {
		charts["gobench.svg"] = goBenchChart(gobench)
	}
	if gc != nil && len(gc.Rates) > 0 {
		charts["gc.svg"] = gcChart(&res, gc)
	}
	return writeReport(*dir, charts, markdown(&res, gc, gobench))
}

// runProxyReport writes the charts and README.md of a proxy run: proxy.json (proxy) and
// checks.txt (the output of test/proxy/run.sh).
func runProxyReport(args []string) error {
	fl := flag.NewFlagSet("proxy-report", flag.ExitOnError)
	dir := fl.String("dir", "docs/e2e-proxy", "results directory")
	if err := fl.Parse(args); err != nil {
		return err
	}
	var res ProxyResults
	if err := readJSON(filepath.Join(*dir, "proxy.json"), &res); err != nil {
		return err
	}
	checks, err := os.ReadFile(filepath.Join(*dir, "checks.txt")) // #nosec G304
	if err != nil {
		return err
	}
	throughput, latency := proxyCharts(&res)
	charts := map[string]string{"proxy-throughput.svg": throughput, "proxy-latency.svg": latency}
	return writeReport(*dir, charts, proxyMarkdown(&res, string(checks)))
}

func writeReport(dir string, charts map[string]string, md string) error {
	for name, svg := range charts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(svg), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(md), 0o644) // #nosec G306
}

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- from the command line
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func connTicks(res *Results) []Tick {
	var t []Tick
	for _, r := range res.Sweep {
		t = append(t, Tick{V: float64(r.Conns), Label: strconv.Itoa(r.Conns)})
	}
	return t
}

func cpuNote(m Meta) string {
	s := m.CPU
	if m.ServerCPUs != "" {
		s += fmt.Sprintf(" · server on CPUs %s, load generator on %s", m.ServerCPUs, m.LoadCPUs)
	}
	return s
}

func throughputChart(res *Results) string {
	s := Series{Name: "requests/s"}
	for _, r := range res.Sweep {
		s.X, s.Y = append(s.X, float64(r.Conns)), append(s.Y, r.RPS)
	}
	return LineChart{
		Title:    "Throughput of /verify by concurrent connections",
		Subtitle: cpuNote(res.Meta), XLabel: "keep-alive connections (one request in flight each)",
		YLabel: "requests per second", XLog: true, XTicks: connTicks(res), YFmt: fmtCount,
		Series: []Series{s}, LabelMax: true,
	}.SVG()
}

func latencyConnsChart(res *Results) string {
	p50, p99, p999 := Series{Name: "p50"}, Series{Name: "p99"}, Series{Name: "p99.9"}
	for _, r := range res.Sweep {
		x := float64(r.Conns)
		p50.X, p50.Y = append(p50.X, x), append(p50.Y, r.Latency.P50)
		p99.X, p99.Y = append(p99.X, x), append(p99.Y, r.Latency.P99)
		p999.X, p999.Y = append(p999.X, x), append(p999.Y, r.Latency.P999)
	}
	return LineChart{
		Title:    "Response time at full load by concurrent connections",
		Subtitle: "closed loop: every connection sends its next request as soon as the answer is in",
		XLabel:   "keep-alive connections", YLabel: "response time (log scale)",
		XLog: true, YLog: true, XTicks: connTicks(res), YFmt: fmtMicros,
		Series: []Series{p50, p99, p999},
	}.SVG()
}

// nines maps a percentile to its "number of nines" position: 90 → 1, 99 → 2, …
func nines(p float64) float64 { return -math.Log10(1 - p/100) }

func spectrumChart(res *Results) string {
	var series []Series
	for _, r := range res.Rates {
		s := Series{Name: fmtCount(r.TargetRate) + " req/s"}
		for _, pt := range r.Spectrum {
			if pt.Percentile >= 100 {
				continue
			}
			s.X, s.Y = append(s.X, nines(pt.Percentile)), append(s.Y, pt.Micros)
		}
		series = append(series, s)
	}
	ticks := []Tick{
		{0, "0%"},
		{nines(50), "50%"},
		{1, "90%"},
		{2, "99%"},
		{3, "99.9%"},
		{4, "99.99%"},
		{5, "99.999%"},
	}
	return LineChart{
		Title: "Response time distribution at fixed request rates",
		Subtitle: fmt.Sprintf("open loop over %d connections; latency counts from when a "+
			"request was due", res.Rates[0].Conns),
		XLabel: "percentile", YLabel: "response time (log scale)", YLog: true,
		XTicks: ticks, YFmt: fmtMicros, Series: series,
	}.SVG()
}

func gcChart(res, gc *Results) string {
	series := func(name string, rs []Result) Series {
		s := Series{Name: name}
		for _, r := range rs {
			s.X, s.Y = append(s.X, r.TargetRate), append(s.Y, r.Latency.P99)
		}
		return s
	}
	var ticks []Tick
	for _, r := range res.Rates {
		ticks = append(ticks, Tick{V: r.TargetRate, Label: fmtCount(r.TargetRate)})
	}
	return LineChart{
		Title:    "p99 response time by request rate and garbage collector setting",
		Subtitle: "same fixed-rate runs as section 3; only the server's GOGC differs",
		XLabel:   "requests per second", YLabel: "p99 response time (log scale)", YLog: true,
		XTicks: ticks, YFmt: fmtMicros,
		Series: []Series{
			series(envName(res.Meta.ServerEnv), res.Rates),
			series(envName(gc.Meta.ServerEnv), gc.Rates),
		},
	}.SVG()
}

func envName(env string) string {
	if env == "" {
		return "GOGC=100 (default)"
	}
	return env
}

func scenarioChart(res *Results) string {
	s := Series{Name: "requests/s"}
	var cats []string
	for _, r := range res.Scenarios {
		cats = append(cats, r.Name)
		s.Y = append(s.Y, r.RPS)
	}
	return BarChart{
		Title: "Throughput by decision path",
		Subtitle: fmt.Sprintf("%d connections, one scenario at a time (see table)",
			res.Scenarios[0].Conns),
		Categories: cats, Series: []Series{s}, Fmt: fmtCount, LabelW: 130,
	}.SVG()
}

func reloadChart(r *Reload) string {
	p50, p99 := Series{Name: "p50 per second"}, Series{Name: "p99 per second"}
	for _, t := range r.Timeline {
		x := float64(t.T) + 0.5
		p50.X, p50.Y = append(p50.X, x), append(p50.Y, t.P50)
		p99.X, p99.Y = append(p99.X, x), append(p99.Y, t.P99)
	}
	var markers []Marker
	for _, e := range r.Events {
		label := "reload"
		if e.ListChanged {
			label = "list"
		}
		markers = append(markers, Marker{X: float64(e.AtMs) / 1000, Label: label})
	}
	var ticks []Tick
	for s := 0; s <= int(r.Seconds); s += 5 {
		ticks = append(ticks, Tick{V: float64(s), Label: fmt.Sprintf("%ds", s)})
	}
	return LineChart{
		Title: fmt.Sprintf("Response time during reloads at %s req/s", fmtCount(r.TargetRate)),
		Subtitle: "vertical lines: POST /reload; \"list\" = the 1 M-entry blocklist changed " +
			"and was rebuilt",
		XLabel: "time", YLabel: "response time (log scale)", YLog: true, XTicks: ticks,
		YFmt: fmtMicros, Series: []Series{p50, p99}, Markers: markers,
	}.SVG()
}

// goBench is one Go benchmark, averaged over its -count runs.
type goBench struct {
	Pkg, Name         string
	NsOp, Min, Max    float64
	BytesOp, AllocsOp float64
	Runs              int
}

var errNoBench = errors.New("no benchmark lines")

func parseGoBench(path string) ([]goBench, error) {
	f, err := os.Open(path) // #nosec G304 -- from the command line
	if err != nil {
		return nil, err
	}
	defer f.Close()
	by := map[string]*goBench{}
	var order []string
	pkg := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "pkg:" {
			pkg = strings.TrimPrefix(fields[1], "github.com/dombyte/gatekeeper/")
		}
		if len(fields) < 4 || !strings.HasPrefix(fields[0], "Benchmark") || fields[3] != "ns/op" {
			continue
		}
		name := fields[0][len("Benchmark"):]
		if i := strings.LastIndexByte(name, '-'); i > 0 {
			name = name[:i]
		}
		ns, _ := strconv.ParseFloat(fields[2], 64)
		key := pkg + " " + name
		b, ok := by[key]
		if !ok {
			b = &goBench{Pkg: pkg, Name: strings.ReplaceAll(name, "_", " "), Min: ns, Max: ns}
			by[key] = b
			order = append(order, key)
		}
		b.NsOp += ns
		b.Min, b.Max = math.Min(b.Min, ns), math.Max(b.Max, ns)
		b.Runs++
		for i := 4; i+1 < len(fields); i += 2 {
			v, _ := strconv.ParseFloat(fields[i], 64)
			switch fields[i+1] {
			case "B/op":
				b.BytesOp = v
			case "allocs/op":
				b.AllocsOp = v
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]goBench, 0, len(order))
	for _, k := range order {
		b := by[k]
		b.NsOp /= float64(b.Runs)
		out = append(out, *b)
	}
	if len(out) == 0 {
		return nil, errNoBench
	}
	return out, nil
}

// hotPath reports the benchmarks of the request path (sub-microsecond).
func hotPath(b goBench) bool {
	return b.NsOp < 1000 && (b.Pkg == "internal/policy" || b.Pkg == "internal/api" ||
		b.Pkg == "internal/metrics" || b.Pkg == "internal/geoip")
}

func goBenchChart(bs []goBench) string {
	s := Series{Name: "ns/op"}
	var cats []string
	allocs := 0.0
	for _, b := range bs {
		if hotPath(b) {
			cats = append(cats, strings.TrimPrefix(b.Pkg, "internal/")+": "+b.Name)
			s.Y = append(s.Y, b.NsOp)
			allocs += b.AllocsOp
		}
	}
	sub := "mean of all -count runs; none of them allocates"
	if allocs > 0 {
		sub = "mean of all -count runs; allocations per operation in the table"
	}
	return BarChart{
		Title:      "Hot path micro-benchmarks (go test -bench), nanoseconds per operation",
		Subtitle:   sub,
		Categories: cats, Series: []Series{s}, LabelW: 330,
		Fmt: func(v float64) string { return trimZero(fmt.Sprintf("%.1f", v)) + " ns" },
	}.SVG()
}

func proxyCharts(p *ProxyResults) (string, string) {
	var proxies []string
	seen := map[string]bool{}
	for _, c := range p.Cases {
		if c.Proxy != "none" && !seen[c.Proxy] {
			seen[c.Proxy] = true
			proxies = append(proxies, c.Proxy)
		}
	}
	thr, lat := make([]Series, len(proxyKinds)), make([]Series, len(proxyKinds))
	for i, k := range proxyKinds {
		thr[i].Name, lat[i].Name = k.name, k.name
		for _, px := range proxies {
			for _, c := range p.Cases {
				if c.Proxy == px && c.Case == k.name {
					thr[i].Y = append(thr[i].Y, c.Throughput.RPS)
					lat[i].Y = append(lat[i].Y, c.Fixed.Latency.P50)
				}
			}
		}
	}
	t := BarChart{
		Title: "Through a reverse proxy: requests per second",
		Subtitle: fmt.Sprintf("%d connections, closed loop; everything in Docker on one "+
			"machine", p.Conns),
		Categories: proxies, Series: thr, Fmt: fmtCount, LabelW: 90,
	}.SVG()
	l := BarChart{
		Title: fmt.Sprintf("Through a reverse proxy: median response time at %s req/s",
			fmtCount(p.Rate)),
		Subtitle:   "the difference between the first two bars is what forward auth adds",
		Categories: proxies, Series: lat, Fmt: fmtMicros, LabelW: 90,
	}.SVG()
	return t, l
}

func sortedStatus(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
