package handler

import (
	"encoding/json"
	"net/http"

	"github.com/dombyte/gatekeeper/internal/config/static"
)

// DebugHandler handles GET /debug requests
func DebugHandler(cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		// This is a placeholder for debug information
		// In a real implementation, this would return detailed debug info

		debugInfo := map[string]interface{}{
			"status": "debug mode enabled",
			"config": map[string]interface{}{
				"port":      cfg.Port,
				"log_level": cfg.Log.Level,
			},
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_ = json.NewEncoder(w).Encode(debugInfo)
	}
}

// DebugReloadHandler handles GET /debug/reload requests
func DebugReloadHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		// This would trigger a reload of the dynamic configuration
		// For now, just return a success message

		response := map[string]interface{}{
			"status":    "reloaded",
			"timestamp": "2024-01-15T10:30:00Z",
			"message":   "dynamic config reloaded successfully",
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_ = json.NewEncoder(w).Encode(response)
	}
}

// DebugConfigHandler handles GET /debug/config requests
func DebugConfigHandler(decisionSvc DecisionService) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		rulesInfo := buildRulesInfo(decisionSvc)
		ipListsInfo := buildIPListsInfo(decisionSvc)

		response := buildConfigResponse(rulesInfo, ipListsInfo)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_ = json.NewEncoder(w).Encode(response)
	}
}

// buildRulesInfo builds the rules information from the decision service.
func buildRulesInfo(decisionSvc DecisionService) []map[string]interface{} {
	rules := decisionSvc.GetRules()
	rulesInfo := make([]map[string]interface{}, len(rules))
	for i, rule := range rules {
		rulesInfo[i] = map[string]interface{}{
			"name":        rule.Name,
			"from":        rule.From,
			"path":        rule.Path,
			"method":      rule.Method,
			"precedence":  rule.Precedence,
			"specificity": rule.Specificity,
			"has_allow":   rule.Allow != nil,
			"has_deny":    rule.Deny != nil,
		}
	}
	return rulesInfo
}

// buildIPListsInfo builds the IP list information from the decision service.
func buildIPListsInfo(decisionSvc DecisionService) []map[string]interface{} {
	ipListNames := decisionSvc.GetIPListNames()
	ipListsInfo := make([]map[string]interface{}, len(ipListNames))
	for i, listName := range ipListNames {
		size := decisionSvc.GetIPListSize(listName)
		ipListsInfo[i] = map[string]interface{}{
			"name": listName,
			"size": size,
		}
	}
	return ipListsInfo
}

// buildConfigResponse builds the debug config response.
func buildConfigResponse(
	rulesInfo []map[string]interface{},
	ipListsInfo []map[string]interface{},
) map[string]interface{} {
	return map[string]interface{}{
		"rules": map[string]interface{}{
			"loaded_count": len(rulesInfo),
			"rules":        rulesInfo,
		},
		"ip_lists": map[string]interface{}{
			"loaded_count": len(ipListsInfo),
			"lists":        ipListsInfo,
		},
		"message": "current configuration",
	}
}
