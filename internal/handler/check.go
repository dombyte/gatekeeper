// Package handler provides HTTP request handlers for the gatekeeper API.
// It implements thin handler functions that delegate to services and format responses.
// All handlers follow the principle of calling service layer, not containing business logic.
package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/middleware"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/rules"
)

// CheckRequest is the request body for POST /check endpoint.
// It contains the client IP and request details to be evaluated against access rules.
type CheckRequest struct {
	// IP is the client IP address to check
	IP string `json:"ip"`
	// Host is the HTTP Host header value
	Host string `json:"host"`
	// Path is the request URL path
	Path string `json:"path"`
	// Method is the HTTP method (optional, defaults to GET)
	Method string `json:"method,omitempty"`
}

// CheckResponse is the response for POST /check endpoint.
// It contains the decision result with detailed information about the evaluation.
type CheckResponse struct {
	// IP is the client IP address from the request
	IP string `json:"ip"`
	// Host is the HTTP Host header value from the request
	Host string `json:"host"`
	// Path is the request URL path from the request
	Path string `json:"path"`
	// Allowed indicates whether the request is permitted
	Allowed bool `json:"allowed"`
	// Reason provides a human-readable explanation for the decision
	Reason string `json:"reason"`
	// Rule is the name of the rule that produced this decision
	Rule string `json:"rule"`
	// MatchedRules lists all rules that matched the request
	MatchedRules []string `json:"matched_rules"`
	// EvaluationTimeNS is the time taken to evaluate in nanoseconds
	EvaluationTimeNS int64 `json:"evaluation_time_ns"`
}

// DecisionService is the interface for decision making.
// It provides methods to evaluate requests against configured rules and retrieve rule information.
// This interface enables dependency injection and mocking for testing.
type DecisionService interface {
	// EvaluateRequest evaluates a request against all configured rules
	// and returns a decision with detailed reasoning.
	EvaluateRequest(ctx context.Context, req *models.Request) (*models.Decision, error)

	// EvaluateRuleByName evaluates a request against a specific rule by name.
	// This bypasses the domain/path matching and directly evaluates the rule's conditions.
	EvaluateRuleByName(
		ctx context.Context,
		ruleName string,
		req *models.Request,
	) (*models.Decision, error)

	// GetRuleNames returns a list of all configured rule names.
	// Useful for debug and introspection endpoints.
	GetRuleNames() []string

	// GetRules returns a list of all parsed rule objects.
	// Useful for debug output to show current rule configuration.
	GetRules() []*rules.Rule

	// GetIPListNames returns the names of all configured IP lists.
	// Useful for introspection of IP list configuration.
	GetIPListNames() []string

	// GetIPListSize returns the number of entries in a specific IP list.
	// Returns 0 if the list doesn't exist.
	GetIPListSize(listName string) int
}

// CheckHandler handles POST /check requests.
// It reads the request body, validates the IP, evaluates against rules,
// and returns the decision as JSON.
func CheckHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Validate request method
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Parse and validate request
		checkReq, err := parseCheckRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Create request model and evaluate
		req, ipAddr := createRequestModel(checkReq)
		ctx := context.Background()

		dec, err := decisionSvc.EvaluateRequest(ctx, req)
		if err != nil {
			http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
			return
		}

		// Enhance decision with parsed IP for logging
		if ipAddr != (netip.Addr{}) {
			dec.IP = ipAddr
		}

		// Store decision for centralized logging
		storeDecisionForLogging(w, dec)

		// Build and send response
		response := buildCheckResponse(checkReq, dec)
		writeCheckResponse(w, cfg, dec, response)
	}
}

// parseCheckRequest reads and parses the request body into a CheckRequest.
func parseCheckRequest(r *http.Request) (*CheckRequest, error) {
	// Read request body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read request body")
	}

	// Parse request
	var checkReq CheckRequest
	if err := json.Unmarshal(body, &checkReq); err != nil {
		return nil, fmt.Errorf("invalid request body")
	}

	// Validate IP is present
	if checkReq.IP == "" {
		return nil, fmt.Errorf("IP address is required")
	}

	return &checkReq, nil
}

// createRequestModel creates a models.Request from a CheckRequest.
// Returns the request and the parsed IP address (zero value if parsing fails).
func createRequestModel(checkReq *CheckRequest) (*models.Request, netip.Addr) {
	req := &models.Request{
		Path:   checkReq.Path,
		Host:   checkReq.Host,
		Method: checkReq.Method,
	}

	// Try to parse IP for logging
	ipAddr, err := netip.ParseAddr(checkReq.IP)
	if err != nil {
		return req, netip.Addr{}
	}
	return req, ipAddr
}

// storeDecisionForLogging stores the decision in the response writer for centralized logging.
func storeDecisionForLogging(w http.ResponseWriter, dec *models.Decision) {
	if dl, ok := w.(middleware.DecisionLogger); ok {
		dl.SetDecision(dec)
	}
}

// buildCheckResponse creates a CheckResponse from a CheckRequest and Decision.
func buildCheckResponse(checkReq *CheckRequest, dec *models.Decision) CheckResponse {
	return CheckResponse{
		IP:               checkReq.IP,
		Host:             checkReq.Host,
		Path:             checkReq.Path,
		Allowed:          dec.Allowed,
		Reason:           dec.Reason,
		Rule:             dec.Rule,
		MatchedRules:     dec.MatchedRules,
		EvaluationTimeNS: dec.EvaluationTimeNS,
	}
}

// writeCheckResponse writes the response with appropriate status code and content type.
func writeCheckResponse(
	w http.ResponseWriter,
	cfg *static.Config,
	dec *models.Decision,
	response CheckResponse,
) {
	// Set content type
	w.Header().Set("Content-Type", "application/json")

	// Set status code based on decision
	if dec.Allowed {
		w.WriteHeader(cfg.Status.Allow)
	} else {
		w.WriteHeader(cfg.Status.Deny)
	}

	// Write response
	_ = json.NewEncoder(w).Encode(response)
}
