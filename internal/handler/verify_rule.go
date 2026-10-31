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
	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
)

// VerifyRuleHandler handles GET /verify/{rule-name} requests
// It evaluates the request against a specific named rule
// Returns empty body for allow, and Access Denied JSON for deny (like normal /verify)
func VerifyRuleHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Get rule name from URL
		ruleName := chi.URLParam(r, "rule-name")
		if ruleName == "" {
			http.Error(w, "Rule name is required", http.StatusBadRequest)
			return
		}

		// Extract and parse client IP
		ip, err := extractAndParseIP(r, cfg)
		if err != nil {
			http.Error(w, "Invalid IP address", http.StatusBadRequest)
			return
		}

		// Extract request details
		host, path, method := extractRequestDetails(r, cfg)

		// Create request model
		req := &models.Request{
			IP:     ip,
			Host:   host,
			Path:   path,
			Method: method,
		}

		// Evaluate against specific rule
		ctx := context.Background()
		dec, err := decisionSvc.EvaluateRuleByName(ctx, ruleName, req)
		if err != nil {
			http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
			return
		}

		// Log the evaluation
		logEvaluation(dec, ip, host, path, ruleName)

		// Set status code and response based on decision
		writeResponse(w, dec, cfg)
	}
}

// extractAndParseIP extracts and parses the client IP from the request
func extractAndParseIP(r *http.Request, cfg *static.Config) (netip.Addr, error) {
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
	return netip.ParseAddr(ipStr)
}

// extractRequestDetails extracts host, path, and method from the request
func extractRequestDetails(r *http.Request, cfg *static.Config) (string, string, string) {
	host := r.Host
	if h := r.Header.Get(cfg.Headers.HostHeader); h != "" {
		host = h
	}

	path := r.URL.Path
	if p := r.Header.Get(cfg.Headers.URIHeader); p != "" {
		path = p
	}

	method := r.Method
	if m := r.Header.Get(cfg.Headers.MethodHeader); m != "" {
		method = m
	}

	return host, path, method
}

// logEvaluation logs the decision evaluation
func logEvaluation(dec *models.Decision, ip netip.Addr, host, path, ruleName string) {
	log.Info().
		Str("ip", ip.String()).
		Str("host", host).
		Str("path", path).
		Str("rule", ruleName).
		Bool("allowed", dec.Allowed).
		Int64("evaluation_time_ns", dec.EvaluationTimeNS).
		Msg("decision by rule")
}

// writeResponse writes the appropriate response based on the decision
func writeResponse(w http.ResponseWriter, dec *models.Decision, cfg *static.Config) {
	if dec.Allowed {
		w.WriteHeader(cfg.Status.Allow)
	} else {
		w.WriteHeader(cfg.Status.Deny)
		// Return JSON response with Access Denied message (like normal /verify)
		response := map[string]string{"message": "Access Denied"}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			// Log error but response already started
			log.Error().Err(err).Msg("failed to encode JSON response")
		}
	}
}
