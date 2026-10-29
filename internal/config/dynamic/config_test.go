package dynamic

import (
	"testing"
)

func TestValidateOptionalFromAndPath(t *testing.T) {
	// Test that rules without from/path are valid (they should default to "*")
	cfg := &Config{
		IPList: make(map[string]IPListConfig),
		Rules: []Rule{
			{
				Name: "rule-without-from-path",
				// From and Path are intentionally omitted
				Allow: map[string]interface{}{
					"ip": "192.168.1.1",
				},
			},
			{
				Name: "rule-with-from-only",
				From: "example.com",
				// Path intentionally omitted
				Deny: map[string]interface{}{
					"ip": "10.0.0.1",
				},
			},
			{
				Name: "rule-with-path-only",
				Path: "/api/*",
				// From intentionally omitted
				Allow: map[string]interface{}{
					"ip": "172.16.0.1",
				},
			},
		},
	}

	// This should not return an error
	err := Validate(cfg)
	if err != nil {
		t.Errorf("Validation should succeed with optional from/path: %v", err)
	}

	// Verify that defaults were applied
	if len(cfg.Rules) != 3 {
		t.Fatalf("Expected 3 rules, got %d", len(cfg.Rules))
	}

	// Check first rule (no from/path)
	if cfg.Rules[0].From != "*" {
		t.Errorf("Expected From to default to '*', got '%s'", cfg.Rules[0].From)
	}
	if cfg.Rules[0].Path != "*" {
		t.Errorf("Expected Path to default to '*', got '%s'", cfg.Rules[0].Path)
	}

	// Check second rule (from only)
	if cfg.Rules[1].From != "example.com" {
		t.Errorf("Expected From to be 'example.com', got '%s'", cfg.Rules[1].From)
	}
	if cfg.Rules[1].Path != "*" {
		t.Errorf("Expected Path to default to '*', got '%s'", cfg.Rules[1].Path)
	}

	// Check third rule (path only)
	if cfg.Rules[2].From != "*" {
		t.Errorf("Expected From to default to '*', got '%s'", cfg.Rules[2].From)
	}
	if cfg.Rules[2].Path != "/api/*" {
		t.Errorf("Expected Path to be '/api/*', got '%s'", cfg.Rules[2].Path)
	}
}

func TestValidateEmptyName(t *testing.T) {
	// Test that empty name is still rejected
	cfg := &Config{
		IPList: make(map[string]IPListConfig),
		Rules: []Rule{
			{
				Name: "", // Empty name should fail
				From: "*",
				Path: "*",
				Allow: map[string]interface{}{
					"ip": "192.168.1.1",
				},
			},
		},
	}

	err := Validate(cfg)
	if err == nil {
		t.Error("Validation should fail with empty rule name")
	}
}

func TestValidateInvalidPrecedence(t *testing.T) {
	// Test that invalid precedence is rejected
	cfg := &Config{
		IPList: make(map[string]IPListConfig),
		Rules: []Rule{
			{
				Name:       "invalid-precedence",
				From:       "*",
				Path:       "*",
				Precedence: "invalid",
				Allow: map[string]interface{}{
					"ip": "192.168.1.1",
				},
			},
		},
	}

	err := Validate(cfg)
	if err == nil {
		t.Error("Validation should fail with invalid precedence")
	}
}

func TestValidateDefaultPrecedence(t *testing.T) {
	// Test that empty precedence defaults to "deny"
	cfg := &Config{
		IPList: make(map[string]IPListConfig),
		Rules: []Rule{
			{
				Name:       "default-precedence",
				From:       "*",
				Path:       "*",
				Precedence: "", // Should default to "deny"
				Allow: map[string]interface{}{
					"ip": "192.168.1.1",
				},
			},
		},
	}

	err := Validate(cfg)
	if err != nil {
		t.Errorf("Validation should succeed: %v", err)
	}

	if cfg.Rules[0].Precedence != "deny" {
		t.Errorf("Expected Precedence to default to 'deny', got '%s'", cfg.Rules[0].Precedence)
	}
}
