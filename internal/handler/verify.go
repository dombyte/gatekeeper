package handler

import (

	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/rs/zerolog/log"
)

// VerifyHandler handles GET /verify requests
// It extracts the client IP from headers and evaluates the request
func VerifyHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract client IP from header
		ipStr := r.Header.Get(cfg.Headers.ClientIPHeader)
		if ipStr == "" {
			ipStr = r.RemoteAddr
		}

		// Handle multiple IPs in X-Forwarded-For (take the first one)
		if strings.Contains(ipStr, ",") {
			ips := strings.Split(ipStr, ",")
			ipStr = strings.TrimSpace(ips[0])
		}

		// Parse IP
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			http.Error(w, "Invalid IP address", http.StatusBadRequest)
			return
		}

		// Get host
		host := r.Host
		if h := r.Header.Get(cfg.Headers.HostHeader); h != "" {
			host = h
		}

		// Get path
		path := r.URL.Path
		if p := r.Header.Get(cfg.Headers.URIHeader); p != "" {
			path = p
		}

		// Get method
		method := r.Method
		if m := r.Header.Get(cfg.Headers.MethodHeader); m != "" {
			method = m
		}

		// Create request model
		req := &models.Request{
			IP:     ip,
			Host:   host,
			Path:   path,
			Method: method,
		}

		// Evaluate
		ctx := context.Background()
		dec, err := decisionSvc.EvaluateRequest(ctx, req)
		if err != nil {
			http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
			return
		}

		// Log the evaluation time in nanoseconds
		log.Info().
			Str("ip", ip.String()).
			Str("host", host).
			Str("path", path).
			Bool("allowed", dec.Allowed).
			Int64("evaluation_time_ns", dec.EvaluationTimeNS).
			Msg("decision")

		// Set status code and response based on decision
		if dec.Allowed {
			w.WriteHeader(cfg.Status.Allow)
		} else {
			w.WriteHeader(cfg.Status.Deny)
			// Return JSON response with Access Denied message
			response := map[string]string{"message": "Access Denied"}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(response); err != nil {
				// Log error but response already started
			}
		}
	}
}
