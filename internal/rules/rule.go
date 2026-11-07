// Package rules provides rule definitions and matching for access control.
// It handles rule parsing from configuration, domain/path pattern matching,
// specificity calculation, and rule list operations.
// Rules are used to determine which access control logic applies to a request.
package rules

import (
	"fmt"
	"strings"

	"github.com/dombyte/gatekeeper/internal/conditions"
)

// Rule represents an access control rule with parsed conditions.
// Rules define which requests match based on domain, path, and method patterns,
// and specify allow/deny conditions to evaluate.
type Rule struct {
	// Name is the unique name of the rule
	Name string
	// From is the domain pattern (supports wildcards like *.example.com)
	From string
	// Path is the URL path pattern (supports wildcards like /path/*)
	Path string
	// Method is the HTTP method pattern (optional, supports * for all methods)
	Method string
	// Precedence determines which takes precedence when both allow and deny match
	// Valid values: "deny" (default) or "allow"
	Precedence string
	// Allow is the parsed allow condition (evaluated against IP address)
	Allow *conditions.Condition
	// Deny is the parsed deny condition (evaluated against IP address)
	Deny *conditions.Condition
	// Specificity is the calculated specificity score (higher = more specific)
	Specificity int
}

// Match checks if the rule matches the given host and path.
// It evaluates domain, path, and method patterns against the provided values.
//
// Parameters:
//   - host: The HTTP Host header value to match
//   - path: The request URL path to match
//
// Returns:
//   - bool: True if all patterns match, false otherwise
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

// matchDomain checks if a domain matches a pattern.
// This function is optimized to avoid string allocations.
// It supports exact matches, wildcard suffixes, and subdomain patterns.
//
// Parameters:
//   - pattern: The domain pattern (may contain wildcards)
//   - domain: The domain to match against
//
// Returns:
//   - bool: True if the domain matches the pattern, false otherwise
func matchDomain(pattern, domain string) bool {
	// Exact match
	if pattern == domain {
		return true
	}

	// Wildcard match
	if len(pattern) > 0 && pattern[0] == '*' {
		return matchDomainWildcard(pattern, domain)
	}

	return false
}

// matchDomainWildcard handles wildcard pattern matching for domains.
// It handles two cases: "*" (matches all) and "*suffix" or "*.domain" patterns.
func matchDomainWildcard(pattern, domain string) bool {
	// "*" matches everything
	if len(pattern) == 1 {
		return true
	}

	// Subdomain match: "*.example.com"
	if pattern[1] == '.' {
		return matchSubdomainPattern(pattern, domain)
	}

	// Simple suffix match: "*suffix"
	return strings.HasSuffix(domain, pattern[1:])
}

// matchSubdomainPattern handles patterns like "*.example.com".
func matchSubdomainPattern(pattern, domain string) bool {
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

// matchPath checks if a path matches a pattern.
// This function is optimized to avoid string allocations.
// It supports exact matches and wildcard patterns (*, /path/*).
//
// Parameters:
//   - pattern: The path pattern (may contain wildcards)
//   - path: The path to match against
//
// Returns:
//   - bool: True if the path matches the pattern, false otherwise
func matchPath(pattern, path string) bool {
	// Exact match
	if pattern == path {
		return true
	}

	// Wildcard match at the end (e.g., "/path/*")
	if matchPathEndWildcard(pattern, path) {
		return true
	}

	// Wildcard in the middle or standalone
	if strings.Contains(pattern, "*") {
		return matchPathMiddleWildcard(pattern, path)
	}

	return false
}

// matchPathEndWildcard checks for wildcard at the end of pattern (e.g., "/path/*").
func matchPathEndWildcard(pattern, path string) bool {
	plen := len(pattern)
	return plen > 1 && pattern[plen-2:] == "/*" &&
		strings.HasPrefix(path, pattern[:plen-2])
}

// matchPathMiddleWildcard handles wildcards in the middle or standalone.
func matchPathMiddleWildcard(pattern, path string) bool {
	plen := len(pattern)
	starIdx := strings.Index(pattern, "*")

	// Single wildcard in middle (e.g., "/path/*/file")
	if starIdx > 0 && starIdx < plen-1 {
		prefix := pattern[:starIdx]
		suffix := pattern[starIdx+1:]
		return strings.HasPrefix(path, prefix) && strings.HasSuffix(path, suffix)
	}

	// "*" alone matches everything
	return plen == 1 && pattern[0] == '*'
}

// calculateSpecificity calculates the specificity score for a rule.
// Higher scores indicate more specific rules:
//   - Exact domain (no *) = +2
//   - Wildcard domain (*) = +1
//   - Exact path (no *) = +2
//   - Wildcard path (/* or *) = +1
//
// Parameters:
//   - from: The domain pattern
//   - path: The path pattern
//
// Returns:
//   - int: The calculated specificity score
func calculateSpecificity(from, path string) int {
	specificity := 0

	// Domain specificity
	if !strings.Contains(from, "*") {
		specificity += 2 // Exact domain
	} else if strings.HasPrefix(from, "*") {
		specificity++ // Wildcard domain
	}

	// Path specificity
	if !strings.Contains(path, "*") {
		specificity += 2 // Exact path
	} else if strings.HasSuffix(path, "/*") {
		specificity++ // Wildcard path
	}

	return specificity
}

// ParseRuleFromConfig parses a rule from the dynamic config structure.
// It parses allow/deny conditions, calculates specificity, and sets defaults.
//
// Parameters:
//   - cfg: The configuration structure containing rule settings
//
// Returns:
//   - *Rule: The parsed rule with conditions and specificity
//   - error: Error if parsing fails (invalid conditions)
func ParseRuleFromConfig(cfg struct {
	Name       string
	From       string
	Path       string
	Method     string
	Precedence string
	Allow      interface{}
	Deny       interface{}
},
) (*Rule, error) {
	rule, err := parseRuleFields(cfg)
	if err != nil {
		return nil, err
	}

	if err := normalizeRulePrecedence(rule); err != nil {
		return nil, err
	}

	return rule, nil
}

// parseRuleFields parses the basic rule fields including conditions.
func parseRuleFields(cfg struct {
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

	if err := parseAllowCondition(cfg.Allow, rule); err != nil {
		return nil, err
	}

	if err := parseDenyCondition(cfg.Deny, rule); err != nil {
		return nil, err
	}

	rule.Specificity = calculateSpecificity(cfg.From, cfg.Path)
	return rule, nil
}

// parseAllowCondition parses the allow condition and sets it on the rule.
func parseAllowCondition(allow interface{}, rule *Rule) error {
	if allow != nil {
		cond, err := conditions.Parse(allow)
		if err != nil {
			return fmt.Errorf("failed to parse allow condition: %w", err)
		}
		rule.Allow = cond
	}
	return nil
}

// parseDenyCondition parses the deny condition and sets it on the rule.
func parseDenyCondition(deny interface{}, rule *Rule) error {
	if deny != nil {
		cond, err := conditions.Parse(deny)
		if err != nil {
			return fmt.Errorf("failed to parse deny condition: %w", err)
		}
		rule.Deny = cond
	}
	return nil
}

// normalizeRulePrecedence sets default precedence if not specified.
func normalizeRulePrecedence(rule *Rule) error {
	if rule.Precedence == "" {
		rule.Precedence = "deny"
	}
	return nil
}

// RuleList is a slice of rules with helper methods for bulk operations.
type RuleList []*Rule

// Match returns all rules that match the given host and path.
// It iterates through all rules and returns those that match both host and path.
//
// Parameters:
//   - host: The HTTP Host header value to match
//   - path: The request URL path to match
//
// Returns:
//   - []*Rule: All rules that match the given host and path
func (r RuleList) Match(host, path string) []*Rule {
	var matched []*Rule
	for _, rule := range r {
		if rule.Match(host, path) {
			matched = append(matched, rule)
		}
	}
	return matched
}
