package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// State is the runtime state exported at scrape time; it is replaced as a whole.
type State struct {
	Routes, Rules, Policies int
	Lists                   []ListState
	GeoIP                   []GeoState
}

// ListState describes one list.
type ListState struct {
	Name               string
	Entries4, Entries6 int
	Sources            []SourceState
}

// SourceState describes one source of a list.
type SourceState struct {
	Location    string
	Up          bool
	LastSuccess time.Time
	Errors      uint64
}

// GeoState describes one GeoIP database.
type GeoState struct {
	Database  string
	Networks  int
	BuildTime time.Time
}

// SetState replaces the exported state.
func (m *Metrics) SetState(s State) { m.state.Store(&s) }

// stateCollector exports the State as constant metrics at scrape time.
type stateCollector struct {
	m *Metrics
}

// Descriptions of the state metrics.
func descs() map[string]*prometheus.Desc {
	d := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(prometheus.BuildFQName(namespace, "", name), help, labels, nil)
	}
	return map[string]*prometheus.Desc{
		"routes":   d("routes", "Configured routes."),
		"rules":    d("rules", "Rules of all routes after expanding policies."),
		"policies": d("policies", "Configured policies."),
		"lists":    d("lists", "Configured IP lists."),
		"entries":  d("list_entries", "Prefixes per list after merging.", "list", "family"),
		"up": d("list_source_up", "1 if the last load or fetch succeeded.",
			"list", "source"),
		"success": d("list_source_last_success_timestamp_seconds",
			"Last successful load or fetch.", "list", "source"),
		"errors": d("list_source_errors_total", "Failed loads and fetches.",
			"list", "source"),
		"networks": d("geoip_networks", "Networks per GeoIP database.", "database"),
		"geo_build": d("geoip_build_timestamp_seconds", "Build date of the GeoIP database.",
			"database"),
	}
}

// Describe sends the descriptions.
func (c *stateCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range descs() {
		ch <- d
	}
}

// Collect sends the current state.
func (c *stateCollector) Collect(ch chan<- prometheus.Metric) {
	s, d := c.m.state.Load(), descs()
	emit := func(desc *prometheus.Desc, t prometheus.ValueType, v float64, labels ...string) {
		m, err := prometheus.NewConstMetric(desc, t, v, labels...)
		if err != nil {
			m = prometheus.NewInvalidMetric(desc, err)
		}
		ch <- m
	}
	emit(d["routes"], prometheus.GaugeValue, float64(s.Routes))
	emit(d["rules"], prometheus.GaugeValue, float64(s.Rules))
	emit(d["policies"], prometheus.GaugeValue, float64(s.Policies))
	emit(d["lists"], prometheus.GaugeValue, float64(len(s.Lists)))
	for _, l := range s.Lists {
		emit(d["entries"], prometheus.GaugeValue, float64(l.Entries4), l.Name, "ipv4")
		emit(d["entries"], prometheus.GaugeValue, float64(l.Entries6), l.Name, "ipv6")
		for _, src := range l.Sources {
			emit(d["up"], prometheus.GaugeValue, boolValue(src.Up), l.Name, src.Location)
			emit(d["errors"], prometheus.CounterValue, float64(src.Errors), l.Name, src.Location)
			if !src.LastSuccess.IsZero() {
				emit(d["success"], prometheus.GaugeValue, unixSeconds(src.LastSuccess),
					l.Name, src.Location)
			}
		}
	}
	for _, g := range s.GeoIP {
		emit(d["networks"], prometheus.GaugeValue, float64(g.Networks), g.Database)
		emit(d["geo_build"], prometheus.GaugeValue, unixSeconds(g.BuildTime), g.Database)
	}
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / float64(time.Second) }
