package api

import (
	"net/netip"

	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

// Truncation of client addresses for log.ip: truncate.
const (
	truncateBits4 = 24
	truncateBits6 = 48
)

// maxLogPath bounds the path in a log line: a client controls it, and every deny is
// logged.
const maxLogPath = 256

// logDecision writes the decision log line when st's mode asks for it. Header values
// are never logged.
func logDecision(log zerolog.Logger, st *State, d policy.Decision, req *policy.Request) {
	if st.LogDecisions == LogNone || (st.LogDecisions == LogDeny && d.Allowed) {
		return
	}
	ev := log.Info().Str("decision", decisionName(d.Allowed)).Str("reason", d.Reason.String())
	ev = withMatch(ev, d)
	if st.LogIP != IPNone {
		ev = ev.Str("ip", formatIP(req.IP, st.LogIP))
	}
	if d.Country != 0 {
		ev = ev.Str("country", util.UnpackCountry(d.Country))
	}
	ev.Str("host", req.Host).Str("path", truncate(req.Path, maxLogPath)).
		Str("method", req.Method).Msg("decision")
}

// truncate returns at most the first n bytes of s.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// withMatch adds the route and rule of d, when there are any.
func withMatch(ev *zerolog.Event, d policy.Decision) *zerolog.Event {
	if d.Route != nil {
		ev = ev.Str("route", d.Route.Name)
	}
	if d.Rule != nil {
		ev = ev.Str("rule", d.Rule.Name)
	}
	return ev
}

// decisionName returns allow or deny.
func decisionName(allowed bool) string {
	if allowed {
		return "allow"
	}
	return "deny"
}

// formatIP returns ip as configured by mode: complete, truncated to its /24 (IPv4) or
// /48 (IPv6) network, or empty.
func formatIP(ip netip.Addr, mode IPMode) string {
	switch {
	case mode == IPNone:
		return ""
	case !ip.IsValid():
		return "invalid"
	case mode == IPTruncate:
		bits := truncateBits6
		if ip.Is4() {
			bits = truncateBits4
		}
		p, err := ip.Prefix(bits)
		if err != nil {
			return "invalid"
		}
		return p.Addr().String()
	default:
		return ip.String()
	}
}
