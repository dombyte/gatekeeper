package rules

import (

	"fmt"
	"strings"

	"github.com/dombyte/gatekeeper/internal/conditions"
)

// Rule represents an access control rule with parsed conditions
type Rule struct {
	// Name is the unique name of the rule
	Name string
	// From is the domain pattern
	From string
	// Path is the URL path pattern
	Path string
	// Method is the HTTP method pattern (optional)
	Method string
	// Precedence determines which takes precedence when both allow and deny match
	// "deny" (default) or "allow"
	Precedence string
	// Allow is the parsed allow condition
	Allow *conditions.Condition
	// Deny is the parsed deny condition
	Deny *conditions.Condition
	// Specificity is the calculated specificity score
	Specificity int
}

// ParseRule parses a rule from the dynamic config
func ParseRule(rule *Rule) (*Rule, error) {
	if rule == nil {
		return nil, fmt.Errorf("rule is nil")
	}

	// Calculate specificity
	rule.Specificity = calculateSpecificity(rule.From, rule.Path)

	// Parse allow condition
	if rule.Allow != nil {
		// Already parsed
	} else {
		// Would be parsed from raw config
	}

	// Parse deny condition
	if rule.Deny != nil {
		// Already parsed
	}

	// Normalize precedence
	if rule.Precedence == "" {
		rule.Precedence = "deny"
	}

	return rule, nil
}

// Match checks if the rule matches the given host and path
func (r *Rule) Match(host, path string) bool {
	// Match domain
	if !matchDomain(r.From, host) {
		return false
	}

	// Match path
	if !matchPath(r.Path, path) {
		return false
	}

	// Match method (if specified)
	if r.Method != "" && r.Method != "*" && r.Method != path {
		return false
	}

	return true
}

// matchDomain checks if a domain matches a pattern
// Optimized to avoid string allocations
func matchDomain(pattern, domain string) bool {
	// Exact match
	if pattern == domain {
		return true
	}

	// Wildcard match (e.g., "*example.com")
	if len(pattern) > 0 && pattern[0] == '*' {
		// Check suffix without allocating
		if len(pattern) == 1 {
			return true // "*" matches everything
		}
		// pattern is "*suffix" or "*.domain"
		if pattern[1] == '.' {
			// Subdomain match: "*.example.com"
			baseDomain := pattern[2:] // Skip "*."
			if len(domain) < len(baseDomain) {
				return false
			}
			// Check domain ends with baseDomain
			if domain[len(domain)-len(baseDomain):] != baseDomain {
				return false
			}
			// Check there's a dot or start before baseDomain
			if len(domain) == len(baseDomain) {
				return true
			}
			return domain[len(domain)-len(baseDomain)-1] == '.'
		}
		// Simple suffix match: "*suffix"
		return strings.HasSuffix(domain, pattern[1:])
	}

	return false
}

// matchPath checks if a path matches a pattern
// Optimized to avoid string allocations
func matchPath(pattern, path string) bool {
	// Exact match
	if pattern == path {
		return true
	}

	plen := len(pattern)
	// Wildcard match at the end (e.g., "/path/*")
	if plen > 1 && pattern[plen-2:] == "/*" {
		prefix := pattern[:plen-2]
		return strings.HasPrefix(path, prefix)
	}

	// Wildcard in the middle (e.g., "/path/*/file")
	if strings.Contains(pattern, "*") {
		// Find the wildcard position
		starIdx := strings.Index(pattern, "*")
		// For simplicity, handle single wildcard
		if starIdx > 0 && starIdx < plen-1 {
			prefix := pattern[:starIdx]
			suffix := pattern[starIdx+1:]
			return strings.HasPrefix(path, prefix) && strings.HasSuffix(path, suffix)
		}
		// "*" alone matches everything
		if plen == 1 && pattern[0] == '*' {
			return true
		}
	}

	return false
}

// calculateSpecificity calculates the specificity score for a rule
func calculateSpecificity(from, path string) int {
	specificity := 0

	// Domain specificity
	if !strings.Contains(from, "*") {
		specificity += 2 // Exact domain
	} else if strings.HasPrefix(from, "*") {
		specificity += 1 // Wildcard domain
	}

	// Path specificity
	if !strings.Contains(path, "*") {
		specificity += 2 // Exact path
	} else if strings.HasSuffix(path, "/*") {
		specificity += 1 // Wildcard path
	}

	return specificity
}

// ParseRuleFromConfig parses a rule from the dynamic config structure
func ParseRuleFromConfig(cfg struct {
	Name       string
	From       string
	Path       string
	Method     string
	Precedence string
	Allow      interface{}
	Deny       interface{}
}) (*Rule, error) {
	rule := &Rule{
		Name:       cfg.Name,
		From:       cfg.From,
		Path:       cfg.Path,
		Method:     cfg.Method,
		Precedence: cfg.Precedence,
	}

	// Parse allow condition
	if cfg.Allow != nil {
		allowCond, err := conditions.Parse(cfg.Allow)
		if err != nil {
			return nil, fmt.Errorf("failed to parse allow condition: %w", err)
		}
		rule.Allow = allowCond
	}

	// Parse deny condition
	if cfg.Deny != nil {
		denyCond, err := conditions.Parse(cfg.Deny)
		if err != nil {
			return nil, fmt.Errorf("failed to parse deny condition: %w", err)
		}
		rule.Deny = denyCond
	}

	// Calculate specificity
	rule.Specificity = calculateSpecificity(cfg.From, cfg.Path)

	// Normalize precedence
	if rule.Precedence == "" {
		rule.Precedence = "deny"
	}

	return rule, nil
}

// RuleList is a slice of rules with helper methods
type RuleList []*Rule

// Match returns all rules that match the given host and path
func (rl RuleList) Match(host, path string) []*Rule {
	var matched []*Rule
	for _, rule := range rl {
		if rule.Match(host, path) {
			matched = append(matched, rule)
		}
	}
	return matched
}

// MostSpecific returns the most specific matching rule
// More efficient: finds the most specific in a single pass
func (rl RuleList) MostSpecific(host, path string) *Rule {
	var mostSpecific *Rule
	
	for _, rule := range rl {
		if rule.Match(host, path) {
			if mostSpecific == nil || rule.Specificity > mostSpecific.Specificity {
				mostSpecific = rule
			}
		}
	}

	return mostSpecific
}
