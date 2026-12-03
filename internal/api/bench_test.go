package api_test

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/policy"
)

// nopWriter is a ResponseWriter that discards everything (no httptest allocations).
type nopWriter struct{ h http.Header }

func (w *nopWriter) Header() http.Header         { return w.h }
func (w *nopWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nopWriter) WriteHeader(int)             {}

func BenchmarkVerify(b *testing.B) {
	st := testState(b, &recorder{})
	st.LogDecisions = api.LogNone
	st.Recorder = nopRecorder{}
	p, _ := newPublicHandler(b, st, nil)
	for name, ip := range map[string]string{
		"allow": "192.0.2.5, 10.0.0.1",
		"deny":  "198.51.100.1",
	} {
		r := forwarded("/verify/admin", "127.0.0.1:1", fwd(ip))
		b.Run(name, func(b *testing.B) {
			w := &nopWriter{h: http.Header{}}
			b.ReportAllocs()
			for b.Loop() {
				p.ServeHTTP(w, r)
			}
		})
	}
	st = pageState(b)
	st.LogDecisions, st.Recorder = api.LogNone, nopRecorder{}
	p, _ = newPublicHandler(b, st, nil)
	r := browser("/verify/admin", "198.51.100.1", nil)
	b.Run("deny page", func(b *testing.B) {
		w := &nopWriter{h: http.Header{}}
		b.ReportAllocs()
		for b.Loop() {
			p.ServeHTTP(w, r)
		}
	})
}

// nopRecorder records nothing.
type nopRecorder struct{}

func (nopRecorder) Decision(string, policy.Decision, netip.Addr, time.Duration) {}
