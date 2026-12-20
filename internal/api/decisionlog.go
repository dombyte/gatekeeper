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

// logDecision writes the decision log line when st's mode asks for it, with the
// request's reference when it has one. Header values are never logged (the reference
// is checked to be a plain token).
func logDecision(log zerolog.Logger, st *State, d policy.Decision, req *policy.Request,
	ref *requestRef,
) {
	if !st.logs(d) {
		return
	}
	ev := log.Info().Str("decision", decisionName(d.Allowed)).Str("reason", d.Reason.String())
	ev = ref.addTo(withMatch(ev, d))
	if st.LogIP != IPNone {
		ev = ev.Str("ip", formatIP(req.IP, st.LogIP))
	}
	if d.Country != 0 {
		ev = ev.Str("country", util.UnpackCountry(d.Country))
	}
	ev.Msg("decision")
}

// logs reports whether the decision log has a line for d.
func (st *State) logs(d policy.Decision) bool {
	return st.LogDecisions == LogAll || (st.LogDecisions == LogDeny && !d.Allowed)
}

// truncate returns at most the first n bytes of s.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// withMatch adds the policy and rule of d, when there are any.
func withMatch(ev *zerolog.Event, d policy.Decision) *zerolog.Event {
	if d.Policy != nil {
		ev = ev.Str("policy", d.Policy.Name)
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

// peerField adds the peer to a warning; the address is formatted only when the sampled
// line is written, not for every request of a flood.
func peerField(peer netip.Addr, mode IPMode) func(*zerolog.Event) {
	return func(ev *zerolog.Event) { ev.Str("peer", formatIP(peer, mode)) }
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
