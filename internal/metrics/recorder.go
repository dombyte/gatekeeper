package metrics

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

// Recorder records decisions of one policy snapshot. Its counters are bound when it is
// created, so Decision does no label lookups.
type Recorder struct {
	m         *Metrics
	routes    [][numDecisions]prometheus.Counter
	rules     []prometheus.Counter
	countries bool
}

// Bind returns the recorder for snapshot s and deletes the series of routes and rules
// that s no longer has. With countries, decisions are also counted per country. Bind is
// called by one goroutine (the reloader).
func (m *Metrics) Bind(s *policy.Snapshot, countries bool) *Recorder {
	r := &Recorder{m: m, countries: countries, rules: make([]prometheus.Counter, s.RuleCount())}
	routes, rules := map[[2]string]bool{}, map[[3]string]bool{}
	for _, rt := range s.Routes() {
		var pair [numDecisions]prometheus.Counter
		for d, decision := range decisionLabels() {
			pair[d] = m.routeVec.WithLabelValues(rt.Name, decision)
			routes[[2]string{rt.Name, decision}] = true
		}
		r.routes = append(r.routes, pair)
		for i := range rt.Rules {
			rule := &rt.Rules[i]
			labels := [3]string{rt.Name, rule.Name, rule.Action.String()}
			r.rules[rule.Index] = m.ruleVec.WithLabelValues(labels[:]...)
			rules[labels] = true
		}
	}
	m.deleteStale(routes, rules)
	return r
}

// deleteStale deletes the route and rule series not in routes and rules.
func (m *Metrics) deleteStale(routes map[[2]string]bool, rules map[[3]string]bool) {
	for labels := range m.boundRoutes {
		if !routes[labels] {
			m.routeVec.DeleteLabelValues(labels[:]...)
		}
	}
	for labels := range m.boundRules {
		if !rules[labels] {
			m.ruleVec.DeleteLabelValues(labels[:]...)
		}
	}
	m.boundRoutes, m.boundRules = routes, rules
}

// Decision records one decision of endpoint (api.Endpoint…) for client ip.
func (r *Recorder) Decision(endpoint string, d policy.Decision, ip netip.Addr,
	elapsed time.Duration,
) {
	e, allowed := endpointIndex(endpoint), boolIndex(d.Allowed)
	v := ipVersionIndex(ip)
	r.m.requests[e][allowed][d.Reason][v].inc(&r.m.lazyMu, func() prometheus.Counter {
		return r.m.requestVec.WithLabelValues(endpointLabels()[e], decisionLabels()[allowed],
			d.Reason.String(), ipVersionLabels()[v])
	})
	r.m.durations[e].Observe(elapsed.Seconds())
	if d.Route != nil && d.Route.Index < len(r.routes) {
		r.routes[d.Route.Index][allowed].Inc()
	}
	if d.Rule != nil && d.Rule.Index < len(r.rules) {
		r.rules[d.Rule.Index].Inc()
	}
	if r.countries {
		r.m.countries.inc(d.Country, allowed)
	}
}

// endpointIndex returns the index of endpoint in endpoints (verify for unknown ones).
func endpointIndex(endpoint string) int {
	switch endpoint {
	case "verify_route":
		return 1
	case "check":
		return 2 //nolint:mnd // index in endpoints
	default:
		return 0
	}
}

// ipVersionIndex returns the index of ip's version in ipVersions.
func ipVersionIndex(ip netip.Addr) int {
	switch {
	case ip.Is4():
		return 1
	case ip.Is6():
		return 2 //nolint:mnd // index in ipVersions
	default:
		return 0
	}
}

func boolIndex(b bool) int {
	if b {
		return 1
	}
	return 0
}

// lazyCounter is a counter bound on first use.
type lazyCounter struct {
	box atomic.Pointer[counterBox]
}

// counterBox holds a bound counter for an atomic pointer.
type counterBox struct{ c prometheus.Counter }

// inc increments the counter, binding it with create (under mu) the first time.
func (l *lazyCounter) inc(mu *sync.Mutex, create func() prometheus.Counter) {
	box := l.box.Load()
	if box == nil {
		mu.Lock()
		if box = l.box.Load(); box == nil {
			box = &counterBox{c: create()}
			l.box.Store(box)
		}
		mu.Unlock()
	}
	box.c.Inc()
}

// countryCounters creates the per-country series on first use, so only countries that
// were seen appear.
type countryCounters struct {
	vec   *prometheus.CounterVec
	mu    sync.Mutex
	slots [util.CountryCount + 1][numDecisions]lazyCounter
}

func newCountryCounters() *countryCounters {
	return &countryCounters{vec: prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "requests_by_country_total",
		Help: "Decisions by country of the client (unknown without GeoIP data).",
	}, []string{"country", "decision"})}
}

// inc counts one decision for the packed country code (0 = unknown).
func (cc *countryCounters) inc(code uint16, allowed int) {
	idx := util.CountryCount
	if code != 0 {
		idx = util.CountryIndex(code)
	}
	cc.slots[idx][allowed].inc(&cc.mu, func() prometheus.Counter {
		label := "unknown"
		if code != 0 {
			label = util.UnpackCountry(code)
		}
		return cc.vec.WithLabelValues(label, decisionLabels()[allowed])
	})
}
