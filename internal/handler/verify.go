package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/middleware"
	"github.com/dombyte/gatekeeper/internal/models"
)

// VerifyHandler handles GET /verify requests.
// It extracts the client IP from headers and evaluates the request against rules.
func VerifyHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract and parse client IP
		ip, err := extractAndParseIP(r, cfg)
		if err != nil {
			http.Error(w, "Invalid IP address", http.StatusBadRequest)
			return
		}

		// Extract request details from headers or request
		host, path, method := extractRequestDetails(r, cfg)

		// Create request model and evaluate
		req := &models.Request{
			IP:     ip,
			Host:   host,
			Path:   path,
			Method: method,
		}

		ctx := context.Background()
		dec, err := decisionSvc.EvaluateRequest(ctx, req)
		if err != nil {
			http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
			return
		}

		// Enhance decision with IP for logging
		dec.IP = ip

		// Store decision for centralized logging
		if dl, ok := w.(middleware.DecisionLogger); ok {
			dl.SetDecision(dec)
		}

		// Write response based on decision
		writeVerifyResponse(w, cfg, dec)
	}
}

// writeVerifyResponse writes the HTTP response based on the decision.
// Allowed requests get the configured allow status code.
// Denied requests get the configured deny status code with a JSON "Access Denied" message.
func writeVerifyResponse(w http.ResponseWriter, cfg *static.Config, dec *models.Decision) {
	if dec.Allowed {
		w.WriteHeader(cfg.Status.Allow)
	} else {
		w.WriteHeader(cfg.Status.Deny)
		// Return JSON response with Access Denied message
		response := map[string]string{"message": "Access Denied"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}
}
