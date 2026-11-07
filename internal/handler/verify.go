package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/middleware"
	"github.com/dombyte/gatekeeper/internal/models"
)

// VerifyHandler handles GET /verify requests.
// It extracts the client IP from headers and evaluates the request against rules.
func VerifyHandler(decisionSvc DecisionService, cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract request data
		reqData, ok := extractVerifyRequestData(r, cfg, w)
		if !ok {
			return
		}

		// Evaluate and respond
		handleVerification(w, decisionSvc, cfg, reqData)
	}
}

// verifyRequestData holds the extracted request data.
type verifyRequestData struct {
	IP     netip.Addr
	Host   string
	Path   string
	Method string
}

// extractVerifyRequestData extracts and validates all request data.
func extractVerifyRequestData(
	r *http.Request,
	cfg *static.Config,
	w http.ResponseWriter,
) (verifyRequestData, bool) {
	ip, err := extractAndParseIP(r, cfg)
	if err != nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return verifyRequestData{}, false
	}

	host, path, method := extractRequestDetails(r, cfg)
	return verifyRequestData{
		IP:     ip,
		Host:   host,
		Path:   path,
		Method: method,
	}, true
}

// handleVerification performs the decision evaluation and writes the response.
func handleVerification(
	w http.ResponseWriter,
	decisionSvc DecisionService,
	cfg *static.Config,
	reqData verifyRequestData,
) {
	ctx := context.Background()
	req := &models.Request{
		IP:     reqData.IP,
		Host:   reqData.Host,
		Path:   reqData.Path,
		Method: reqData.Method,
	}

	dec, err := decisionSvc.EvaluateRequest(ctx, req)
	if err != nil {
		http.Error(w, fmt.Sprintf("Evaluation error: %v", err), http.StatusInternalServerError)
		return
	}

	dec.IP = reqData.IP

	if dl, ok := w.(middleware.DecisionLogger); ok {
		dl.SetDecision(dec)
	}

	writeVerifyResponse(w, cfg, dec)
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
