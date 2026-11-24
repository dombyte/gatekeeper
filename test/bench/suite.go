package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Results is the output of suite.
type Results struct {
	Meta      Meta     `json:"meta"`
	Idle      Idle     `json:"idle"`
	Sweep     []Result `json:"sweep"`
	Scenarios []Result `json:"scenarios"`
	Rates     []Result `json:"rates"`
	Logging   []Result `json:"logging"`
	Reload    *Reload  `json:"reload,omitempty"`
}

// Meta describes the machine and the run.
type Meta struct {
	Date        string  `json:"date"`
	Label       string  `json:"label,omitempty"`
	CPU         string  `json:"cpu"`
	CPUs        int     `json:"cpus"`
	Kernel      string  `json:"kernel"`
	ServerCPUs  string  `json:"server_cpus,omitempty"`
	LoadCPUs    string  `json:"load_cpus,omitempty"`
	Gatekeeper  string  `json:"gatekeeper"`
	GoVersion   string  `json:"go_version"`
	Routes      int     `json:"routes"`
	ListEntries int     `json:"list_entries"`
	Duration    float64 `json:"duration_s"`
	Warmup      float64 `json:"warmup_s"`
	StartupS    float64 `json:"startup_s,omitempty"`
	ServerEnv   string  `json:"server_env,omitempty"`
}

// Idle is the server's memory before any load.
type Idle struct {
	RSSBytes  float64 `json:"rss_bytes"`
	HeapBytes float64 `json:"heap_inuse_bytes"`
}

// ServerUsage is what the server reported for the measured phase.
type ServerUsage struct {
	CPUSeconds     float64 `json:"cpu_seconds"`
	Cores          float64 `json:"cores"`
	CPUPerRequest  float64 `json:"cpu_us_per_request"`
	HandlerMean    float64 `json:"handler_mean_us"`
	RSSBytes       float64 `json:"rss_bytes"`
	HeapInuseBytes float64 `json:"heap_inuse_bytes"`
}

// Reload is the reload-under-load run.
type Reload struct {
	Result
	Events []ReloadEvent `json:"events"`
}

// ReloadEvent is one POST /reload during the run.
type ReloadEvent struct {
	AtMs   int64   `json:"at_ms"`
	TookMs float64 `json:"took_ms"`
	OK     bool    `json:"ok"`
	// ListChanged: the 1 M-entry blocklist was modified before the reload, so its table
	// was rebuilt; otherwise the reload reused it.
	ListChanged bool `json:"list_changed"`
}

type suite struct {
	target, admin, config string
	dur, warmup           time.Duration
	sf                    ScenarioFile
	mix                   [][]byte
	byName                map[string][][]byte
	client                *http.Client
	conns                 []int
	rateConns             int
	steps                 map[string]bool
	baseline              []Result
	serverEnv             string
	maxRPS                float64
	bestConns             int
}

func runSuite(args []string) error {
	fs := flag.NewFlagSet("suite", flag.ExitOnError)
	s := &suite{client: &http.Client{Timeout: 2 * time.Minute}, byName: map[string][][]byte{}}
	fs.StringVar(&s.target, "target", "127.0.0.1:8080", "public listener")
	fs.StringVar(&s.admin, "admin", "127.0.0.1:9090", "admin listener")
	fs.StringVar(&s.config, "config", "", "main config file (enables the decision log run)")
	scen := fs.String("scenarios", "", "scenarios.json from gen (required)")
	out := fs.String("out", "results.json", "output file")
	fs.DurationVar(&s.dur, "duration", 10*time.Second, "measured time per run")
	fs.DurationVar(&s.warmup, "warmup", 2*time.Second, "warmup per run (not measured)")
	conns := fs.String("conns", "1,2,4,8,16,32,64,128,256,512", "connection sweep")
	fs.IntVar(&s.rateConns, "rate-conns", 128, "connections for the fixed-rate runs")
	baseline := fs.String("baseline", "", "results.json whose sweep sets the rates "+
		"(instead of running the sweep)")
	fs.StringVar(&s.serverEnv, "server-env", "", "environment of the server, for the report")
	steps := fs.String("steps", "sweep,scenarios,rates,logging,reload", "steps to run")
	fs.Float64Var(&s.maxRPS, "max-rps", 0, "highest throughput for the rate steps "+
		"(default: measured by the sweep)")
	fs.IntVar(&s.bestConns, "best-conns", 0, "connections for scenarios and logging "+
		"(default: from the sweep)")
	var meta Meta
	fs.StringVar(&meta.Label, "label", "", "free text describing the run")
	fs.StringVar(&meta.ServerCPUs, "server-cpus", "", "CPUs the server is pinned to")
	fs.StringVar(&meta.LoadCPUs, "load-cpus", "", "CPUs the load generator is pinned to")
	fs.Float64Var(&meta.StartupS, "startup", 0, "measured startup time in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s.steps = map[string]bool{}
	for _, st := range strings.Split(*steps, ",") {
		s.steps[strings.TrimSpace(st)] = true
	}
	if err := s.init(*scen, *conns); err != nil {
		return err
	}
	if *baseline != "" {
		var b Results
		if err := readJSON(*baseline, &b); err != nil {
			return err
		}
		s.baseline = b.Sweep
	}
	res, err := s.run(meta)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*out, raw, 0o600)
}

func (s *suite) init(path, conns string) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- from the command line
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &s.sf); err != nil {
		return err
	}
	for _, c := range strings.Split(conns, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(c))
		if err != nil {
			return err
		}
		s.conns = append(s.conns, n)
	}
	// The mix interleaves the scenarios, so consecutive requests take different paths.
	for i := range variantsEach {
		for _, sc := range s.sf.Scenarios {
			if i < len(sc.Requests) {
				s.mix = append(s.mix, encode(sc.Requests[i], ModeVerify, "/verify"))
			}
		}
	}
	for _, sc := range s.sf.Scenarios {
		for _, r := range sc.Requests {
			s.byName[sc.Name] = append(s.byName[sc.Name], encode(r, ModeVerify, "/verify"))
		}
	}
	return nil
}

func (s *suite) run(meta Meta) (*Results, error) {
	if err := s.sanity(); err != nil {
		return nil, err
	}
	m, err := s.scrape()
	if err != nil {
		return nil, err
	}
	res := &Results{Meta: s.meta(meta, m), Idle: Idle{
		RSSBytes:  m.value("process_resident_memory_bytes"),
		HeapBytes: m.value("go_memstats_heap_inuse_bytes"),
	}}
	steps := []struct {
		name string
		run  func(*Results) error
	}{
		{"sweep", s.sweep},
		{"scenarios", s.scenarios},
		{"rates", s.rates},
		{"logging", s.logging},
		{"reload", s.reload},
	}
	for _, st := range steps {
		if !s.steps[st.name] {
			continue
		}
		if err := st.run(res); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func (s *suite) meta(meta Meta, m metricSet) Meta {
	meta.Date = time.Now().UTC().Format(time.RFC3339)
	meta.CPU, meta.CPUs, meta.Kernel = cpuModel(), hostCPUs(), kernel()
	meta.GoVersion = m.label("gatekeeper_build_info", "go_version")
	meta.Gatekeeper = m.label("gatekeeper_build_info", "version") + " (" +
		m.label("gatekeeper_build_info", "commit") + ")"
	meta.Routes, meta.ListEntries = s.sf.Routes, s.sf.ListEntries
	meta.Duration, meta.Warmup = s.dur.Seconds(), s.warmup.Seconds()
	meta.ServerEnv = s.serverEnv
	return meta
}

// sanity sends every request once and checks its expected status, so a wrong setup
// (proxy not trusted, missing GeoIP) cannot produce fast but meaningless numbers.
func (s *suite) sanity() error {
	c, err := dial(s.target)
	if err != nil {
		return err
	}
	defer c.close()
	for _, sc := range s.sf.Scenarios {
		for i, req := range s.byName[sc.Name] {
			status, err := c.do(req)
			if err != nil {
				return fmt.Errorf("sanity %s: %w", sc.Name, err)
			}
			if status != sc.Expect {
				return fmt.Errorf("sanity %s #%d: status %d, want %d (%s)", sc.Name, i, status,
					sc.Expect, sc.Requests[i].IP)
			}
		}
	}
	fmt.Println("sanity: every scenario request got its expected status")
	return nil
}

// measured runs l and attaches the server's usage during the measured phase.
func (s *suite) measured(name string, l Load) (Result, error) {
	l.Addr, l.Warmup, l.Duration = s.target, s.warmup, s.dur
	var before metricSet
	var mu sync.Mutex
	mu.Lock()
	during := l.During
	l.During = func(t time.Time) {
		before, _ = s.scrape()
		mu.Unlock()
		if during != nil {
			during(t)
		}
	}
	r, err := Run(l)
	if err != nil {
		return r, fmt.Errorf("%s: %w", name, err)
	}
	mu.Lock()
	after, err := s.scrape()
	if err != nil {
		return r, err
	}
	r.Name, r.Server = name, usage(before, after, r)
	fmt.Printf("%-34s conns %4d  %9.0f req/s  p50 %7.1f µs  p99 %8.1f µs  "+
		"server %.2f cores, %.2f µs CPU/req\n", name, r.Conns, r.RPS, r.Latency.P50,
		r.Latency.P99, r.Server.Cores, r.Server.CPUPerRequest)
	return r, nil
}

func usage(before, after metricSet, r Result) *ServerUsage {
	cpu := after.value("process_cpu_seconds_total") - before.value("process_cpu_seconds_total")
	count := after.sumOf("gatekeeper_request_duration_seconds_count") -
		before.sumOf("gatekeeper_request_duration_seconds_count")
	sum := after.sumOf("gatekeeper_request_duration_seconds_sum") -
		before.sumOf("gatekeeper_request_duration_seconds_sum")
	u := &ServerUsage{
		CPUSeconds: cpu, Cores: cpu / r.Seconds,
		RSSBytes:       after.value("process_resident_memory_bytes"),
		HeapInuseBytes: after.value("go_memstats_heap_inuse_bytes"),
	}
	if count > 0 {
		u.CPUPerRequest = cpu / count * 1e6
		u.HandlerMean = sum / count * 1e6
	}
	return u
}

func (s *suite) sweep(res *Results) error {
	for _, c := range s.conns {
		r, err := s.measured("mix", Load{Conns: c, Requests: s.mix})
		if err != nil {
			return err
		}
		res.Sweep = append(res.Sweep, r)
	}
	return nil
}

// best returns the connections for single-scenario runs and the highest throughput,
// from the flags or else from the sweep.
func (s *suite) best(sweep []Result) (int, float64) {
	c, top := 64, 0.0
	if len(sweep) == 0 {
		sweep = s.baseline
	}
	if len(sweep) > 0 {
		c, top = bestConns(sweep)
	}
	if s.bestConns > 0 {
		c = s.bestConns
	}
	if s.maxRPS > 0 {
		top = s.maxRPS
	}
	return c, top
}

// bestConns is the smallest connection count within 3 % of the highest throughput.
func bestConns(sweep []Result) (int, float64) {
	top := 0.0
	for _, r := range sweep {
		top = math.Max(top, r.RPS)
	}
	for _, r := range sweep {
		if r.RPS >= 0.97*top {
			return r.Conns, top
		}
	}
	return sweep[len(sweep)-1].Conns, top
}

func (s *suite) scenarios(res *Results) error {
	c, _ := s.best(res.Sweep)
	for _, sc := range s.sf.Scenarios {
		r, err := s.measured(sc.Name, Load{Conns: c, Requests: s.byName[sc.Name]})
		if err != nil {
			return err
		}
		r.Description, r.Expect = sc.Description, sc.Expect
		res.Scenarios = append(res.Scenarios, r)
	}
	return nil
}

// rateFractions are the fixed rates as a share of the highest closed-loop throughput.
var rateFractions = []float64{0.05, 0.25, 0.5, 0.75, 0.9}

func (s *suite) rates(res *Results) error {
	_, top := s.best(res.Sweep)
	if top == 0 {
		return fmt.Errorf("rates: no throughput known: run the sweep, or pass -max-rps")
	}
	for _, f := range rateFractions {
		rate := math.Round(top*f/1000) * 1000
		r, err := s.measured(fmt.Sprintf("mix @ %.0f%% of max", f*100),
			Load{Conns: s.rateConns, Rate: rate, Requests: s.mix})
		if err != nil {
			return err
		}
		res.Rates = append(res.Rates, r)
	}
	return nil
}

// logging compares log.decisions none (the suite's default) with deny and all, switched
// at runtime through the config file and POST /reload.
func (s *suite) logging(res *Results) error {
	if s.config == "" {
		return nil
	}
	c, _ := s.best(res.Sweep)
	for _, mode := range []string{"none", "deny", "all"} {
		if err := s.setDecisions(mode); err != nil {
			return err
		}
		r, err := s.measured("mix, log.decisions: "+mode, Load{Conns: c, Requests: s.mix})
		if err != nil {
			return err
		}
		res.Logging = append(res.Logging, r)
	}
	return s.setDecisions("none")
}

func (s *suite) setDecisions(mode string) error {
	raw, err := os.ReadFile(s.config)
	if err != nil {
		return err
	}
	text := string(raw)
	for _, m := range []string{"none", "deny", "all"} {
		text = strings.Replace(text, "decisions: "+m+"}", "decisions: "+mode+"}", 1)
	}
	if err := os.WriteFile(s.config, []byte(text), 0o600); err != nil {
		return err
	}
	_, err = s.postReload()
	return err
}

// reload runs a fixed rate of a quarter of the maximum for three times the run duration
// and triggers POST /reload every half run duration; every second reload follows a change
// of the 1 M-entry blocklist (the table is rebuilt while requests keep being served).
// Without -config it is skipped.
func (s *suite) reload(res *Results) error {
	if s.config == "" {
		return nil
	}
	_, top := s.best(res.Sweep)
	var events []ReloadEvent
	var mu sync.Mutex
	every := s.dur / 2
	if every < time.Second {
		every = time.Second
	}
	l := Load{Conns: s.rateConns, Rate: math.Round(top*0.25/1000) * 1000, Requests: s.mix}
	l.During = func(start time.Time) {
		for t := every; t < 3*s.dur-every/2; t += every {
			time.Sleep(time.Until(start.Add(t)))
			at := time.Since(start)
			changed := len(events)%2 == 1 && s.touchList(len(events)) == nil
			took, err := s.postReload()
			mu.Lock()
			events = append(events, ReloadEvent{
				AtMs:   at.Milliseconds(),
				TookMs: float64(took.Microseconds()) / 1e3, OK: err == nil,
				ListChanged: changed,
			})
			mu.Unlock()
		}
	}
	saved := s.dur
	s.dur = 3 * s.dur
	r, err := s.measured("mix @ 25% with POST /reload", l)
	s.dur = saved
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	res.Reload = &Reload{Result: r, Events: events}
	return nil
}

// touchList appends one address to the blocklist, so the next reload rebuilds it.
func (s *suite) touchList(n int) error {
	path := filepath.Join(filepath.Dir(s.config), "lists", "blocklist.txt")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- generated
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "203.0.113.%d\n", n%250+1); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *suite) postReload() (time.Duration, error) {
	start := time.Now()
	resp, err := s.client.Post("http://"+s.admin+"/reload", "application/json", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("reload: %d %s", resp.StatusCode, body)
	}
	return time.Since(start), nil
}

// metricSet is a parsed Prometheus text exposition: series line → value.
type metricSet map[string]float64

func (s *suite) scrape() (metricSet, error) {
	resp, err := s.client.Get("http://" + s.admin + "/metrics")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	m := metricSet{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err == nil {
			m[line[:i]] = v
		}
	}
	return m, sc.Err()
}

func (m metricSet) value(name string) float64 { return m[name] }

// sumOf adds every series of a metric (all label combinations).
func (m metricSet) sumOf(name string) float64 {
	var sum float64
	for k, v := range m {
		if k == name || strings.HasPrefix(k, name+"{") {
			sum += v
		}
	}
	return sum
}

// label returns a label value of the first series of a metric.
func (m metricSet) label(name, label string) string {
	for k := range m {
		if !strings.HasPrefix(k, name+"{") {
			continue
		}
		_, rest, ok := strings.Cut(strings.Replace(k, "{", ",", 1), ","+label+`="`)
		if ok {
			v, _, _ := strings.Cut(rest, `"`)
			return v
		}
	}
	return ""
}

func cpuModel() string {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return runtime.GOARCH
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return runtime.GOARCH
}

// hostCPUs counts the logical CPUs of the machine (runtime.NumCPU sees only the CPUs
// this process is pinned to).
func hostCPUs() int {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return runtime.NumCPU()
	}
	return strings.Count(string(raw), "\nprocessor") + 1
}

func kernel() string {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return runtime.GOOS
	}
	return runtime.GOOS + " " + strings.TrimSpace(string(raw))
}
