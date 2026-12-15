// Package metrics exports gatekeeper's Prometheus metrics from its own registry (never
// the global one). Request counters are bound once per policy snapshot, so recording a
// decision is a few atomic adds without label lookups; list, GeoIP and configuration
// gauges are read from a state snapshot at scrape time.
package metrics

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

const namespace = "gatekeeper"

// ErrMissingDependency is wrapped by constructor errors for a nil dependency.
var ErrMissingDependency = errors.New("metrics: missing dependency")

// Sizes of the label value sets of the pre-bound request counters.
const (
	numEndpoints  = 3
	numDecisions  = 2
	numIPVersions = 3
)

// Label values; the position is the index of the pre-bound counters.
func endpointLabels() [numEndpoints]string {
	return [...]string{"verify", "check", "decide"}
}

func decisionLabels() [numDecisions]string { return [...]string{"deny", "allow"} }

func ipVersionLabels() [numIPVersions]string { return [...]string{"none", "4", "6"} }

// requestDurationBuckets cover handler times from 25 µs to 10 ms.
func requestDurationBuckets() []float64 {
	return []float64{0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01}
}

// BuildInfo is exported as gatekeeper_build_info.
type BuildInfo struct {
	Version, Commit, GoVersion string
}

// Metrics owns the registry and the metric vectors.
type Metrics struct {
	reg           *prometheus.Registry
	clock         util.Clock
	start         time.Time
	requestVec    *prometheus.CounterVec
	requests      [numEndpoints][numDecisions][policy.ReasonCount][numIPVersions]lazyCounter
	durations     [numEndpoints]prometheus.Observer
	policyVec     *prometheus.CounterVec
	ruleVec       *prometheus.CounterVec
	countries     *countryCounters
	lazyMu        sync.Mutex
	reloads       *prometheus.CounterVec
	lastReload    prometheus.Gauge
	lastOK        prometheus.Gauge
	restart       prometheus.Gauge
	state         atomic.Pointer[State]
	boundPolicies map[[2]string]bool
	boundRules    map[[3]string]bool
}

// New registers all metrics on a new registry.
func New(b BuildInfo, clock util.Clock) (*Metrics, error) {
	if clock == nil {
		return nil, fmt.Errorf("%w: Clock", ErrMissingDependency)
	}
	m := &Metrics{
		reg: prometheus.NewRegistry(), clock: clock, start: clock.Now(),
		boundPolicies: map[[2]string]bool{}, boundRules: map[[3]string]bool{},
	}
	m.state.Store(&State{})
	cs := []prometheus.Collector{
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfo(b), m.uptime(), m.startTime(), &stateCollector{m: m},
	}
	cs = append(cs, m.requestMetrics()...)
	cs = append(cs, m.reloadMetrics()...)
	for _, c := range cs {
		if err := m.reg.Register(c); err != nil {
			return nil, fmt.Errorf("metrics: register: %w", err)
		}
	}
	return m, nil
}

// Handler serves the metrics in the Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// buildInfo returns gatekeeper_build_info.
func buildInfo(b BuildInfo) prometheus.Collector {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "build_info", Help: "Build information, always 1.",
		ConstLabels: prometheus.Labels{
			"version": b.Version, "commit": b.Commit, "go_version": b.GoVersion,
		},
	})
	g.Set(1)
	return g
}

// uptime returns gatekeeper_uptime_seconds.
func (m *Metrics) uptime() prometheus.Collector {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: namespace, Name: "uptime_seconds", Help: "Seconds since the start.",
	}, func() float64 { return m.clock.Now().Sub(m.start).Seconds() })
}

// startTime returns gatekeeper_start_time_seconds.
func (m *Metrics) startTime() prometheus.Collector {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "start_time_seconds", Help: "Start time (Unix seconds).",
	})
	g.Set(float64(m.start.UnixNano()) / float64(time.Second))
	return g
}

// requestMetrics creates the request vectors. Request series are created on first use,
// so impossible combinations (allow for an untrusted peer) never appear.
func (m *Metrics) requestMetrics() []prometheus.Collector {
	m.requestVec = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "requests_total", Help: "Decisions by endpoint.",
	}, []string{"endpoint", "decision", "reason", "ip_version"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "request_duration_seconds",
		Help: "Time to handle a decision request.", Buckets: requestDurationBuckets(),
	}, []string{"endpoint"})
	m.policyVec = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "policy_requests_total", Help: "Decisions per policy.",
	}, []string{"policy", "decision"})
	m.ruleVec = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "rule_matches_total", Help: "Decisions per rule.",
	}, []string{"policy", "rule", "action"})
	m.countries = newCountryCounters()
	for e, endpoint := range endpointLabels() {
		m.durations[e] = duration.WithLabelValues(endpoint)
	}
	return []prometheus.Collector{m.requestVec, duration, m.policyVec, m.ruleVec, m.countries.vec}
}

// reloadMetrics creates the reload counter and gauges.
func (m *Metrics) reloadMetrics() []prometheus.Collector {
	m.reloads = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "reloads_total", Help: "Reloads by trigger and result.",
	}, []string{"trigger", "result"})
	m.lastReload = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "last_reload_success_timestamp_seconds",
		Help: "Time the current configuration was applied (Unix seconds).",
	})
	m.lastOK = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "last_reload_successful",
		Help: "1 if the last reload succeeded.",
	})
	m.restart = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "restart_required",
		Help: "1 when restart-only settings changed since the start.",
	})
	return []prometheus.Collector{m.reloads, m.lastReload, m.lastOK, m.restart}
}

// Reload records the result of a reload.
func (m *Metrics) Reload(trigger string, ok bool) {
	result := "failure"
	if ok {
		result = "success"
		m.lastReload.Set(float64(m.clock.Now().UnixNano()) / float64(time.Second))
		m.lastOK.Set(1)
	} else {
		m.lastOK.Set(0)
	}
	m.reloads.WithLabelValues(trigger, result).Inc()
}

// ConfigRejected keeps gatekeeper_last_reload_successful at 0 after a successful reload
// of lists or GeoIP files while the configuration on disk is not applied.
func (m *Metrics) ConfigRejected() { m.lastOK.Set(0) }

// RestartRequired sets gatekeeper_restart_required.
func (m *Metrics) RestartRequired(required bool) {
	if required {
		m.restart.Set(1)
		return
	}
	m.restart.Set(0)
}
