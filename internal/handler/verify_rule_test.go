package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/rules"
	"github.com/go-chi/chi/v5"
)

// MockDecisionService implements DecisionService for testing
type MockDecisionService struct {
	RuleEvaluations map[string]*models.Decision
	RuleNames       []string
	IPListNames     []string
	IPListSizes     map[string]int
	MockRules       []*rules.Rule
}

func (m *MockDecisionService) EvaluateRequest(
	ctx context.Context,
	req *models.Request,
) (*models.Decision, error) {
	// Default implementation for testing
	return &models.Decision{
		Allowed:          true,
		Reason:           "allowed by default",
		EvaluationTimeNS: 100,
	}, nil
}

func (m *MockDecisionService) EvaluateRuleByName(
	ctx context.Context,
	ruleName string,
	req *models.Request,
) (*models.Decision, error) {
	if dec, ok := m.RuleEvaluations[ruleName]; ok {
		return dec, nil
	}
	return &models.Decision{
		Allowed:          false,
		Reason:           "rule not found: " + ruleName,
		EvaluationTimeNS: 100,
	}, nil
}

func (m *MockDecisionService) GetRuleNames() []string {
	return m.RuleNames
}

func (m *MockDecisionService) GetRules() []*rules.Rule {
	return m.MockRules
}

func (m *MockDecisionService) GetIPListNames() []string {
	return m.IPListNames
}

func (m *MockDecisionService) GetIPListSize(listName string) int {
	if m.IPListSizes != nil {
		return m.IPListSizes[listName]
	}
	return 0
}

func TestVerifyRuleHandler(t *testing.T) {
	// Setup mock service
	mockSvc := &MockDecisionService{
		RuleEvaluations: map[string]*models.Decision{
			"test-rule": {
				Allowed:          true,
				Reason:           "allowed by test-rule",
				Rule:             "test-rule",
				EvaluationTimeNS: 1000,
			},
		},
		RuleNames: []string{"test-rule", "another-rule"},
	}

	cfg := &static.Config{
		Headers: static.HeadersConfig{
			ClientIPHeader: "X-Forwarded-For",
			HostHeader:     "X-Host",
			URIHeader:      "X-URI",
			MethodHeader:   "X-Method",
		},
		Status: static.StatusConfig{
			Allow: http.StatusOK,
			Deny:  http.StatusForbidden,
		},
	}

	handler := VerifyRuleHandler(mockSvc, cfg)

	// Test with rule that exists and allows
	// Need to set up chi context for URL params
	req := httptest.NewRequest("GET", "/verify/test-rule", nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("rule-name", "test-rule")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	req.Header.Set("X-Forwarded-For", "192.168.1.1")
	req.Header.Set("X-Host", "example.com")
	w := httptest.NewRecorder()

	handler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200 for allowed rule, got %d", w.Code)
	}

	// For allowed requests, body should be empty
	if w.Body.Len() != 0 {
		t.Errorf("Expected empty body for allowed request, got: %s", w.Body.String())
	}

	// Test with rule that doesn't exist (should be denied)
	req2 := httptest.NewRequest("GET", "/verify/nonexistent", nil)
	ctx2 := chi.NewRouteContext()
	ctx2.URLParams.Add("rule-name", "nonexistent")
	req2 = req2.WithContext(context.WithValue(req2.Context(), chi.RouteCtxKey, ctx2))
	req2.Header.Set("X-Forwarded-For", "192.168.1.1")
	w2 := httptest.NewRecorder()

	handler(w2, req2)

	if w2.Code != http.StatusForbidden {
		t.Errorf("Expected status 403 for nonexistent rule, got %d", w2.Code)
	}

	// For denied requests, body should contain Access Denied message
	var resp2 map[string]string
	if err := json.NewDecoder(w2.Body).Decode(&resp2); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp2["message"] != "Access Denied" {
		t.Errorf("Expected 'Access Denied' message, got: %s", resp2["message"])
	}

	if w2.Header().Get("Content-Type") != "application/json" {
		t.Errorf("Expected Content-Type to be application/json")
	}
}

func TestVerifyRuleHandlerWithIP(t *testing.T) {
	mockSvc := &MockDecisionService{
		RuleEvaluations: map[string]*models.Decision{
			"ip-rule": {
				Allowed:          true,
				Reason:           "IP allowed",
				EvaluationTimeNS: 500,
			},
		},
	}

	cfg := &static.Config{
		Headers: static.HeadersConfig{
			ClientIPHeader: "X-Forwarded-For",
		},
		Status: static.StatusConfig{
			Allow: http.StatusOK,
			Deny:  http.StatusForbidden,
		},
	}

	handler := VerifyRuleHandler(mockSvc, cfg)

	req := httptest.NewRequest("GET", "/verify/ip-rule", nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("rule-name", "ip-rule")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	w := httptest.NewRecorder()

	handler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// For allowed requests, body should be empty
	if w.Body.Len() != 0 {
		t.Errorf("Expected empty body for allowed request, got: %s", w.Body.String())
	}
}

func TestVerifyRuleHandlerMultipleIPs(t *testing.T) {
	mockSvc := &MockDecisionService{
		RuleEvaluations: map[string]*models.Decision{
			"multi-ip-rule": {
				Allowed:          true,
				Reason:           "first IP selected",
				EvaluationTimeNS: 100,
			},
		},
	}

	cfg := &static.Config{
		Headers: static.HeadersConfig{
			ClientIPHeader: "X-Forwarded-For",
		},
		Status: static.StatusConfig{
			Allow: http.StatusOK,
			Deny:  http.StatusForbidden,
		},
	}

	handler := VerifyRuleHandler(mockSvc, cfg)

	// Test with multiple IPs in X-Forwarded-For
	req := httptest.NewRequest("GET", "/verify/multi-ip-rule", nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("rule-name", "multi-ip-rule")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 192.168.1.1, 172.16.0.1")
	w := httptest.NewRecorder()

	handler(w, req)

	// For allowed requests, body should be empty
	if w.Body.Len() != 0 {
		t.Errorf("Expected empty body for allowed request, got: %s", w.Body.String())
	}
}

func TestVerifyRuleHandlerInvalidIP(t *testing.T) {
	mockSvc := &MockDecisionService{}

	cfg := &static.Config{
		Headers: static.HeadersConfig{
			ClientIPHeader: "X-Forwarded-For",
		},
		Status: static.StatusConfig{
			Allow: http.StatusOK,
			Deny:  http.StatusForbidden,
		},
	}

	handler := VerifyRuleHandler(mockSvc, cfg)

	// Test with invalid IP
	req := httptest.NewRequest("GET", "/verify/test-rule", nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("rule-name", "test-rule")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	req.Header.Set("X-Forwarded-For", "invalid-ip")
	w := httptest.NewRecorder()

	handler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 for invalid IP, got %d", w.Code)
	}
}
