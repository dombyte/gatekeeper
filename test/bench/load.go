package main

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Load describes one load run.
type Load struct {
	// Addr is host:port of the server.
	Addr string
	// Conns is the number of keep-alive connections (one request in flight each).
	Conns int
	// Rate is the target total request rate per second; 0 = as fast as possible
	// (closed loop: each connection sends its next request when the answer arrived).
	Rate float64
	// Warmup is run first and not recorded.
	Warmup, Duration time.Duration
	// Requests are sent round-robin; each connection starts at another offset.
	Requests [][]byte
	// During is called once the measured phase starts (e.g. to trigger reloads).
	During func(start time.Time)
}

// Result is the outcome of one load run.
type Result struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Expect      int            `json:"expect,omitempty"`
	Conns       int            `json:"conns"`
	TargetRate  float64        `json:"target_rate,omitempty"`
	Seconds     float64        `json:"seconds"`
	Requests    int64          `json:"requests"`
	Errors      int64          `json:"errors"`
	Status      map[string]int `json:"status"`
	RPS         float64        `json:"rps"`
	Latency     Latency        `json:"latency"`
	Spectrum    []Point        `json:"spectrum"`
	Timeline    []Second       `json:"timeline,omitempty"`
	Server      *ServerUsage   `json:"server,omitempty"`
	// LoadCores is the CPU the load generator itself used (all its threads).
	LoadCores float64 `json:"load_cores"`
}

// Latency summarises the response times in microseconds.
type Latency struct {
	Mean  float64 `json:"mean_us"`
	P50   float64 `json:"p50_us"`
	P90   float64 `json:"p90_us"`
	P99   float64 `json:"p99_us"`
	P999  float64 `json:"p99_9_us"`
	P9999 float64 `json:"p99_99_us"`
	Max   float64 `json:"max_us"`
}

// Point is one point of the percentile spectrum.
type Point struct {
	Percentile float64 `json:"p"`
	Micros     float64 `json:"us"`
}

// Second is one second of a timeline.
type Second struct {
	T        int     `json:"t"`
	Requests int     `json:"requests"`
	P50      float64 `json:"p50_us"`
	P99      float64 `json:"p99_us"`
	Max      float64 `json:"max_us"`
}

// worker holds what one connection measured.
type worker struct {
	lat    []int64  // nanoseconds
	at     []uint32 // milliseconds since the start of the measured phase
	status [600]int
	errs   int64
	err    error
}

// Run executes the load. Latency is measured from the moment a request was due (fixed
// rate) or sent (closed loop) to the last byte of the answer, so a stalled server
// cannot hide its delay by slowing the sender down (coordinated omission).
func Run(l Load) (Result, error) {
	workers := make([]*worker, l.Conns)
	conns := make([]*conn, l.Conns)
	for i := range conns {
		c, err := dial(l.Addr)
		if err != nil {
			closeAll(conns)
			return Result{}, fmt.Errorf("dial %s: %w", l.Addr, err)
		}
		conns[i] = c
	}
	start := time.Now()
	measure := start.Add(l.Warmup)
	cpuAtMeasure := make(chan time.Duration, 1)
	go func() {
		time.Sleep(time.Until(measure))
		cpuAtMeasure <- selfCPU()
	}()
	end := measure.Add(l.Duration)
	var wg sync.WaitGroup
	for i := range workers {
		w := &worker{}
		workers[i] = w
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w.loop(l, conns[i], i, start, measure, end)
		}(i)
	}
	if l.During != nil {
		time.Sleep(time.Until(measure))
		go l.During(measure)
	}
	wg.Wait()
	cpu := selfCPU() - <-cpuAtMeasure
	res, err := collect(l, workers)
	res.LoadCores = cpu.Seconds() / l.Duration.Seconds()
	return res, err
}

// selfCPU is the user and system CPU time of this process.
func selfCPU() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func closeAll(conns []*conn) {
	for _, c := range conns {
		if c != nil {
			c.close()
		}
	}
}

func (w *worker) loop(l Load, c *conn, id int, start, measure, end time.Time) {
	defer func() {
		if c != nil {
			c.close()
		}
	}()
	var interval time.Duration
	if l.Rate > 0 {
		interval = time.Duration(float64(time.Second) * float64(l.Conns) / l.Rate)
	}
	// Spread the connections over the first interval and over the request list.
	next := start.Add(interval * time.Duration(id) / time.Duration(l.Conns))
	n := id * len(l.Requests) / l.Conns
	var done time.Time
	for {
		sent := time.Now()
		if interval > 0 {
			sent = w.wait(next, done)
			next = next.Add(interval)
		}
		if !sent.Before(end) {
			return
		}
		status, err := c.do(l.Requests[n%len(l.Requests)])
		done = time.Now()
		n++
		if err != nil {
			if !errors.Is(err, errClosed) {
				w.errs++
				w.err = err
			}
			c.close()
			if c, err = dial(l.Addr); err != nil {
				w.err, c = err, nil
				return
			}
			if status == 0 {
				continue
			}
		}
		if sent.Before(measure) {
			continue
		}
		w.status[status]++
		w.lat = append(w.lat, int64(done.Sub(sent)))
		w.at = append(w.at, uint32(sent.Sub(measure)/time.Millisecond))
	}
}

// wait sleeps until the request is due and returns the time its latency counts from.
// When the previous answer came after the due time, the server delayed this request and
// its latency counts from the due time (coordinated omission). Otherwise it counts from
// the actual send: a late wake-up of the sender's timer (Go timers can overshoot by up
// to a millisecond on an idle machine) is not the server's latency.
func (w *worker) wait(due, prevDone time.Time) time.Time {
	if prevDone.After(due) {
		return due
	}
	if d := time.Until(due); d > 0 {
		time.Sleep(d)
	}
	return time.Now()
}

func collect(l Load, workers []*worker) (Result, error) {
	res := Result{
		Conns: l.Conns, TargetRate: l.Rate, Seconds: l.Duration.Seconds(),
		Status: map[string]int{},
	}
	var all []int64
	var at []uint32
	var lastErr error
	for _, w := range workers {
		all = append(all, w.lat...)
		at = append(at, w.at...)
		res.Errors += w.errs
		if w.err != nil {
			lastErr = w.err
		}
		for code, n := range w.status {
			if n > 0 {
				res.Status[fmt.Sprint(code)] += n
			}
		}
	}
	if len(all) == 0 {
		return res, fmt.Errorf("no responses (last error: %v)", lastErr)
	}
	res.Requests = int64(len(all))
	res.RPS = float64(len(all)) / l.Duration.Seconds()
	res.Timeline = timeline(all, at)
	slices.Sort(all)
	res.Latency = summarize(all)
	res.Spectrum = spectrum(all)
	return res, nil
}

func pct(sorted []int64, p float64) float64 {
	i := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	i = max(0, min(i, len(sorted)-1))
	return float64(sorted[i]) / 1e3
}

func summarize(sorted []int64) Latency {
	var sum float64
	for _, v := range sorted {
		sum += float64(v)
	}
	return Latency{
		Mean: sum / float64(len(sorted)) / 1e3,
		P50:  pct(sorted, 50), P90: pct(sorted, 90), P99: pct(sorted, 99),
		P999: pct(sorted, 99.9), P9999: pct(sorted, 99.99),
		Max: float64(sorted[len(sorted)-1]) / 1e3,
	}
}

// spectrumPoints are the percentiles of the latency spectrum chart.
var spectrumPoints = []float64{
	0, 10, 25, 50, 75, 90, 95, 97.5, 99, 99.5, 99.75, 99.9, 99.95,
	99.975, 99.99, 99.995, 99.999, 100,
}

func spectrum(sorted []int64) []Point {
	out := make([]Point, 0, len(spectrumPoints))
	for _, p := range spectrumPoints {
		v := float64(sorted[0]) / 1e3
		if p > 0 {
			v = pct(sorted, p)
		}
		out = append(out, Point{Percentile: p, Micros: v})
	}
	return out
}

// timeline groups the samples by second of the measured phase.
func timeline(lat []int64, at []uint32) []Second {
	buckets := map[int][]int64{}
	last := 0
	for i, ms := range at {
		s := int(ms / 1000)
		buckets[s] = append(buckets[s], lat[i])
		last = max(last, s)
	}
	out := make([]Second, 0, len(buckets))
	for s := 0; s <= last; s++ {
		b := buckets[s]
		if len(b) == 0 {
			continue
		}
		slices.Sort(b)
		out = append(out, Second{
			T: s, Requests: len(b), P50: pct(b, 50), P99: pct(b, 99),
			Max: float64(b[len(b)-1]) / 1e3,
		})
	}
	return out
}
