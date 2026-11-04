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

// CheckRequest is the request body for POST /check
type CheckRequest struct {
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Method string `json:"method,omitempty"`
}

// CheckResponse is the response for POST /check
type CheckResponse struct {
	IP               string   `json:"ip"`
	Host             string   `json:"host"`
	Path             string   `json:"path"`
	Allowed          bool     `json:"allowed"`
	Reason           string   `json:"reason"`
	Rule             string   `json:"rule"`
	MatchedRules     []string `json:"matched_rules"`
	EvaluationTimeNS int64    `json:"evaluation_time_ns"`
}

// DecisionService is the interface for decision making
type DecisionService interface {
	EvaluateRequest(ctx context.Context, req *models.Request) (*models.Decision, error)
	EvaluateRuleByName(ctx context.Context, ruleName string, req *models.Request) (*models.Decision, error)
	GetRuleNames() []string
	GetRules() []*rules.Rule
	GetIPListNames() []string
	GetIPListSize(listName string) int
}

// CheckHandler handles POST /check requests
func CheckHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Only allow POST
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Read request body
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusBadRequest)
			return
		}

		// Parse request
		var checkReq CheckRequest
		if err := json.Unmarshal(body, &checkReq); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		// Validate IP
		if checkReq.IP == "" {
			http.Error(w, "IP address is required", http.StatusBadRequest)
			return
		}

		// Create request model
		req := &models.Request{
			Path:   checkReq.Path,
			Host:   checkReq.Host,
			Method: checkReq.Method,
		}

		// Parse IP - would parse here
		// For now, just pass through

		// Evaluate
		ctx := context.Background()
		dec, err := decisionSvc.EvaluateRequest(ctx, req)
		if err != nil {
			http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
			return
		}

		// Add IP to decision for logging
		if ipAddr, err := netip.ParseAddr(checkReq.IP); err == nil {
			dec.IP = ipAddr
		}

		// Store decision in response writer for centralized logging
		if dl, ok := w.(middleware.DecisionLogger); ok {
			dl.SetDecision(dec)
		}

		// Build response
		response := CheckResponse{
			IP:               checkReq.IP,
			Host:             checkReq.Host,
			Path:             checkReq.Path,
			Allowed:          dec.Allowed,
			Reason:           dec.Reason,
			Rule:             dec.Rule,
			MatchedRules:     dec.MatchedRules,
			EvaluationTimeNS: dec.EvaluationTimeNS,
		}

		// Set content type
		w.Header().Set("Content-Type", "application/json")

		// Set status code based on decision
		if dec.Allowed {
			w.WriteHeader(cfg.Status.Allow)
		} else {
			w.WriteHeader(cfg.Status.Deny)
		}

		// Write response
		if err := json.NewEncoder(w).Encode(response); err != nil {
			// Log error but response already started
		}
	}
}
