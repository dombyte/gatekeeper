package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/middleware"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
)

// VerifyRuleHandler handles GET /verify/{rule-name} requests
// It evaluates the request against a specific named rule
// Returns empty body for allow, and Access Denied JSON for deny (like normal /verify)
func VerifyRuleHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract and validate request data
		reqData, ruleName, ok := extractRuleRequestData(r, cfg, w)
		if !ok {
			return
		}

		// Evaluate and respond
		handleRuleEvaluation(w, decisionSvc, cfg, ruleName, reqData)
	}
}

// ruleRequestData holds the extracted request data for rule verification.
type ruleRequestData struct {
	IP     netip.Addr
	Host   string
	Path   string
	Method string
}

// extractRuleRequestData extracts and validates all request data including rule name.
func extractRuleRequestData(
	r *http.Request,
	cfg *static.Config,
	w http.ResponseWriter,
) (ruleRequestData, string, bool) {
	// Get rule name from URL
	ruleName := chi.URLParam(r, "rule-name")
	if ruleName == "" {
		http.Error(w, "Rule name is required", http.StatusBadRequest)
		return ruleRequestData{}, "", false
	}

	// Extract and parse client IP
	ip, err := extractAndParseIP(r, cfg)
	if err != nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return ruleRequestData{}, "", false
	}

	// Extract request details
	host, path, method := extractRequestDetails(r, cfg)

	return ruleRequestData{
		IP:     ip,
		Host:   host,
		Path:   path,
		Method: method,
	}, ruleName, true
}

// handleRuleEvaluation performs the rule evaluation and writes the response.
func handleRuleEvaluation(
	w http.ResponseWriter,
	decisionSvc DecisionService,
	cfg *static.Config,
	ruleName string,
	reqData ruleRequestData,
) {
	ctx := context.Background()
	req := &models.Request{
		IP:     reqData.IP,
		Host:   reqData.Host,
		Path:   reqData.Path,
		Method: reqData.Method,
	}

	dec, err := decisionSvc.EvaluateRuleByName(ctx, ruleName, req)
	if err != nil {
		http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
		return
	}

	// Add IP to decision for logging
	dec.IP = reqData.IP

	// Store decision in response writer for centralized logging
	if dl, ok := w.(middleware.DecisionLogger); ok {
		dl.SetDecision(dec)
	}

	// Set status code and response based on decision
	writeResponse(w, dec, cfg)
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
