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
func matchDomain(pattern, domain string) bool {
	// Exact match
	if pattern == domain {
		return true
	}

	// Wildcard match
	if strings.HasPrefix(pattern, "*") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(domain, suffix)
	}

	// Subdomain match (pattern like "*.example.com")
	if strings.HasPrefix(pattern, "*.") {
		baseDomain := strings.TrimPrefix(pattern, "*.")
		// Check if domain ends with baseDomain
		if !strings.HasSuffix(domain, baseDomain) {
			return false
		}
		// Check if the part before baseDomain is non-empty
		prefix := strings.TrimSuffix(domain, baseDomain)
		return strings.HasSuffix(prefix, ".") || prefix == ""
	}

	return false
}

// matchPath checks if a path matches a pattern
func matchPath(pattern, path string) bool {
	// Exact match
	if pattern == path {
		return true
	}

	// Wildcard match at the end
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return strings.HasPrefix(path, prefix) || path == prefix
	}

	// Wildcard in the middle
	if strings.Contains(pattern, "*") {
		// Simple wildcard matching
		parts := strings.Split(pattern, "*")
		if len(parts) != 2 {
			return false
		}
		return strings.HasPrefix(path, parts[0]) && strings.HasSuffix(path, parts[1])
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
func (rl RuleList) MostSpecific(host, path string) *Rule {
	matched := rl.Match(host, path)
	if len(matched) == 0 {
		return nil
	}

	// Find the rule with highest specificity
	mostSpecific := matched[0]
	for _, rule := range matched[1:] {
		if rule.Specificity > mostSpecific.Specificity {
			mostSpecific = rule
		}
	}

	return mostSpecific
}
