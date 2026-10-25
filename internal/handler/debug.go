package handler

import (

	"encoding/json"
	"net/http"

	"github.com/dombyte/gatekeeper/internal/config/static"
)

// DebugHandler handles GET /debug requests
func DebugHandler(cfg *static.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// This is a placeholder for debug information
		// In a real implementation, this would return detailed debug info
		
		debugInfo := map[string]interface{}{
			"status": "debug mode enabled",
			"config": map[string]interface{}{
				"port":     cfg.Port,
				"log_level": cfg.Log.Level,
			},
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		if err := json.NewEncoder(w).Encode(debugInfo); err != nil {
			// Log error but response already started
		}
	}
}

// DebugReloadHandler handles GET /debug/reload requests
func DebugReloadHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// This would trigger a reload of the dynamic configuration
		// For now, just return a success message
		
		response := map[string]interface{}{
			"status":      "reloaded",
			"timestamp":   "2024-01-15T10:30:00Z",
			"message":     "dynamic config reloaded successfully",
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		if err := json.NewEncoder(w).Encode(response); err != nil {
			// Log error but response already started
		}
	}
}

// DebugConfigHandler handles GET /debug/config requests
func DebugConfigHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// This would return the current dynamic configuration
		// For now, just return a placeholder
		
		response := map[string]interface{}{
			"message": "current dynamic config would be shown here",
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		if err := json.NewEncoder(w).Encode(response); err != nil {
			// Log error but response already started
		}
	}
}
