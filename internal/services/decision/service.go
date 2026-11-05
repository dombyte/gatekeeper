// Package decision provides the decision service for evaluating requests against rules.
// It handles rule matching, precedence logic, and condition evaluation to determine
// whether a request should be allowed or denied.
package decision

import (
	"context"
	"time"

	"github.com/dombyte/gatekeeper/internal/conditions"
	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/rules"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Service provides decision making functionality
type Service struct {
	rules     []*rules.Rule
	ipManager conditions.IPListChecker
	evaluator *conditions.Evaluator
	logger    zerolog.Logger
}

// SetLogger sets the logger for the service (used by factory)
func (s *Service) SetLogger(logger zerolog.Logger) {
	s.logger = logger
}

// SetEvaluator sets the evaluator for the service (used by factory)
func (s *Service) SetEvaluator(eval *conditions.Evaluator) {
	s.evaluator = eval
}

// NewDecisionService creates a new decision service
func NewDecisionService(
	ruleConfigs []dynamic.Rule,
	ipManager conditions.IPListChecker,
) (*Service, error) {
	s := &Service{
		ipManager: ipManager,
		logger:    log.Logger, // Default logger
	}

	// Create evaluator
	s.evaluator = conditions.NewEvaluator(ipManager)

	// Parse rules
	rulesList, err := s.parseRuleConfigs(ruleConfigs)
	if err != nil {
		return nil, err
	}
	s.rules = rulesList

	return s, nil
}

// ReloadRules reloads the rules from the provided configuration
func (s *Service) ReloadRules(ruleConfigs []dynamic.Rule) error {
	rulesList, err := s.parseRuleConfigs(ruleConfigs)
	if err != nil {
		return err
	}
	s.rules = rulesList
	return nil
}

// parseRuleConfigs parses a slice of dynamic.Rule into rules.Rule
func (s *Service) parseRuleConfigs(ruleConfigs []dynamic.Rule) ([]*rules.Rule, error) {
	rulesList := make([]*rules.Rule, len(ruleConfigs))
	for i, cfg := range ruleConfigs {
		rule, err := rules.ParseRuleFromConfig(struct {
			Name       string
			From       string
			Path       string
			Method     string
			Precedence string
			Allow      interface{}
			Deny       interface{}
		}{
			Name:       cfg.Name,
			From:       cfg.From,
			Path:       cfg.Path,
			Method:     cfg.Method,
			Precedence: cfg.Precedence,
			Allow:      cfg.Allow,
			Deny:       cfg.Deny,
		})
		if err != nil {
			return nil, err
		}
		rulesList[i] = rule
	}
	return rulesList, nil
}

// EvaluateRequest evaluates a request and returns a decision
func (s *Service) EvaluateRequest(
	_ context.Context,
	req *models.Request,
) (*models.Decision, error) {
	startTime := time.Now()

	// If no rules configured at all, allow
	if len(s.rules) == 0 {
		return s.noRulesDecision(startTime), nil
	}

	// Find matching rules
	ruleList := rules.RuleList(s.rules)
	matchedRules := ruleList.Match(req.Host, req.Path)

	// Get most specific rule
	mostSpecific := s.findMostSpecificRule(matchedRules)

	// If no rules match, deny (secure by default)
	if mostSpecific == nil {
		return s.noMatchingRulesDecision(startTime), nil
	}

	// Evaluate the most specific rule and populate decision
	return s.evaluateWithContext(mostSpecific, req, matchedRules, startTime)
}

// EvaluateIP evaluates an IP with host and path
func (s *Service) EvaluateIP(
	_ context.Context,
	_ string,
	_ string,
	_ string,
) (*models.Decision, error) {
	// Parse IP
	// Would parse IP here
	return nil, nil
}

// findMostSpecificRule finds the most specific rule from a list of matched rules.
// It returns nil if no rules are provided.
//
// Parameters:
//   - matchedRules: The list of rules that matched the request
//
// Returns:
//   - *rules.Rule: The most specific rule, or nil if no rules matched
func (s *Service) findMostSpecificRule(matchedRules []*rules.Rule) *rules.Rule {
	if len(matchedRules) == 0 {
		return nil
	}

	mostSpecific := matchedRules[0]
	for _, r := range matchedRules[1:] {
		if r.Specificity > mostSpecific.Specificity {
			mostSpecific = r
		}
	}
	return mostSpecific
}

// getMatchedRuleNames extracts the names from a list of matched rules.
//
// Parameters:
//   - matchedRules: The list of rules that matched
//
// Returns:
//   - []string: The names of all matched rules
func (s *Service) getMatchedRuleNames(matchedRules []*rules.Rule) []string {
	names := make([]string, len(matchedRules))
	for i, r := range matchedRules {
		names[i] = r.Name
	}
	return names
}

// noRulesDecision returns a decision for when no rules are configured.
// This is the default allow-all behavior.
//
// Parameters:
//   - startTime: The start time for evaluation time calculation
//
// Returns:
//   - *models.Decision: The decision allowing the request
func (s *Service) noRulesDecision(startTime time.Time) *models.Decision {
	return &models.Decision{
		Allowed:          true,
		Reason:           "no rules configured",
		EvaluationTimeNS: time.Since(startTime).Nanoseconds(),
	}
}

// noMatchingRulesDecision returns a decision for when no rules match.
// This is the secure-by-default deny behavior.
//
// Parameters:
//   - startTime: The start time for evaluation time calculation
//
// Returns:
//   - *models.Decision: The decision denying the request
func (s *Service) noMatchingRulesDecision(startTime time.Time) *models.Decision {
	return &models.Decision{
		Allowed:          false,
		Reason:           "no matching rules",
		MatchedRules:     []string{},
		EvaluationTimeNS: time.Since(startTime).Nanoseconds(),
	}
}

// evaluateWithContext evaluates a rule and populates the decision with matched rules and timing.
//
// Parameters:
//   - rule: The rule to evaluate
//   - req: The request to evaluate against
//   - matchedRules: All rules that matched the request
//   - startTime: The start time for evaluation time calculation
//
// Returns:
//   - *models.Decision: The populated decision
//   - error: Error if evaluation fails
func (s *Service) evaluateWithContext(
	rule *rules.Rule,
	req *models.Request,
	matchedRules []*rules.Rule,
	startTime time.Time,
) (*models.Decision, error) {
	matchedRuleNames := s.getMatchedRuleNames(matchedRules)

	dec, err := s.evaluateRule(rule, req)
	if err != nil {
		return nil, err
	}

	dec.MatchedRules = matchedRuleNames
	dec.EvaluationTimeNS = time.Since(startTime).Nanoseconds()

	return dec, nil
}

// EvaluateRuleByName evaluates a request against a specific rule by name
// When using rule-name explicitly, we skip the from/path match check for performance
// and directly evaluate the rule's allow/deny conditions
func (s *Service) EvaluateRuleByName(
	_ context.Context,
	ruleName string,
	req *models.Request,
) (*models.Decision, error) {
	startTime := time.Now()

	// Find the rule by name
	rule := s.findRuleByName(ruleName)

	if rule == nil {
		return &models.Decision{
			Allowed:          false,
			Reason:           "rule not found: " + ruleName,
			EvaluationTimeNS: time.Since(startTime).Nanoseconds(),
		}, nil
	}

	// Skip from/path matching when rule is explicitly specified by name
	// Directly evaluate the rule's allow/deny conditions
	dec, err := s.evaluateRule(rule, req)
	if err != nil {
		return nil, err
	}

	dec.Rule = ruleName
	dec.EvaluationTimeNS = time.Since(startTime).Nanoseconds()

	return dec, nil
}

// findRuleByName finds a rule by its name
func (s *Service) findRuleByName(name string) *rules.Rule {
	for _, r := range s.rules {
		if r.Name == name {
			return r
		}
	}
	return nil
}

// GetRuleNames returns a list of all rule names
func (s *Service) GetRuleNames() []string {
	names := make([]string, len(s.rules))
	for i, r := range s.rules {
		names[i] = r.Name
	}
	return names
}

// GetRules returns a list of all rules (for debug output)
func (s *Service) GetRules() []*rules.Rule {
	return s.rules
}

// GetIPListNames returns the names of all IP lists
func (s *Service) GetIPListNames() []string {
	// The ipManager is conditions.IPListChecker which is an interface
	// We need to check if it has GetListNames method
	if listChecker, ok := s.ipManager.(interface{ GetListNames() []string }); ok {
		return listChecker.GetListNames()
	}
	return []string{}
}

// GetIPListSize returns the size of a specific IP list
func (s *Service) GetIPListSize(listName string) int {
	// The ipManager is conditions.IPListChecker which is an interface
	// We need to check if it has Size method
	if listChecker, ok := s.ipManager.(interface{ Size(listName string) int }); ok {
		return listChecker.Size(listName)
	}
	return 0
}

// evaluateRule evaluates a single rule against a request
func (s *Service) evaluateRule(rule *rules.Rule, req *models.Request) (*models.Decision, error) {
	hasAllow := rule.Allow != nil
	hasDeny := rule.Deny != nil

	// Case 1: Both allow and deny defined
	if hasAllow && hasDeny {
		return s.evaluateRuleBothConditions(rule, req)
	}

	// Case 2: Only allow defined (whitelist mode)
	if hasAllow && !hasDeny {
		return s.evaluateRuleAllowOnly(rule, req)
	}

	// Case 3: Only deny defined (blacklist mode)
	if !hasAllow && hasDeny {
		return s.evaluateRuleDenyOnly(rule, req)
	}

	// Case 4: Neither defined
	s.logger.Warn().Str("rule", rule.Name).Msg("rule has no allow or deny conditions")
	return &models.Decision{
		Allowed: false,
		Reason:  "no conditions in rule: " + rule.Name,
		Rule:    rule.Name,
	}, nil
}

// evaluateRuleBothConditions evaluates a rule with both allow and deny conditions
func (s *Service) evaluateRuleBothConditions(
	rule *rules.Rule,
	req *models.Request,
) (*models.Decision, error) {
	allowMatch, err := s.evaluator.Evaluate(rule.Allow, req.IP)
	if err != nil {
		return nil, err
	}

	denyMatch, err := s.evaluator.Evaluate(rule.Deny, req.IP)
	if err != nil {
		return nil, err
	}

	// Apply precedence
	if rule.Precedence == "allow" {
		return s.applyAllowPrecedence(allowMatch, denyMatch, rule)
	}
	return s.applyDenyPrecedence(allowMatch, denyMatch, rule)
}

// applyPrecedence applies precedence logic based on allowFirst flag.
// If allowFirst is true, allow conditions take precedence over deny.
// If allowFirst is false, deny conditions take precedence over allow.
func (s *Service) applyPrecedence(
	allowMatch, denyMatch bool,
	rule *rules.Rule,
	allowFirst bool,
) (*models.Decision, error) {
	if allowFirst {
		if allowMatch {
			return s.createDecision(true, "allowed by rule: "+rule.Name, rule.Name), nil
		}
		if denyMatch {
			return s.createDecision(false, "denied by rule: "+rule.Name, rule.Name), nil
		}
	} else {
		if denyMatch {
			return s.createDecision(false, "denied by rule: "+rule.Name, rule.Name), nil
		}
		if allowMatch {
			return s.createDecision(true, "allowed by rule: "+rule.Name, rule.Name), nil
		}
	}
	return s.createDecision(false, "no matching condition in rule: "+rule.Name, rule.Name), nil
}

// applyAllowPrecedence applies allow-first precedence logic.
// Allow conditions are evaluated first; if matched, the request is allowed.
// Otherwise, deny conditions are checked.
func (s *Service) applyAllowPrecedence(
	allowMatch, denyMatch bool,
	rule *rules.Rule,
) (*models.Decision, error) {
	return s.applyPrecedence(allowMatch, denyMatch, rule, true)
}

// applyDenyPrecedence applies deny-first precedence logic.
// Deny conditions are evaluated first; if matched, the request is denied.
// Otherwise, allow conditions are checked.
func (s *Service) applyDenyPrecedence(
	allowMatch, denyMatch bool,
	rule *rules.Rule,
) (*models.Decision, error) {
	return s.applyPrecedence(allowMatch, denyMatch, rule, false)
}

// evaluateRuleAllowOnly evaluates a rule with only allow conditions (whitelist mode).
// In this mode, the rule acts as a whitelist: only IPs that match the allow
// conditions are permitted. This is useful for restricting access to specific
// known-good IPs.
//
// The logic flow:
//  1. Evaluate the allow condition against the request IP
//  2. If evaluation fails, propagate the error
//  3. If IP matches allow condition, return allowed decision
//  4. If IP doesn't match, return denied decision (not in allow list)
//
// logic (whitelist vs blacklist). The structure is necessarily similar because both
// evaluate a single condition and return opposite decisions. Combining them would
// reduce readability and make the code harder to understand and maintain.
//
// logic (whitelist vs blacklist).
//
//nolint:dupl // Justified: Allow-only and deny-only rules have symmetric but opposite
func (s *Service) evaluateRuleAllowOnly(
	rule *rules.Rule,
	req *models.Request,
) (*models.Decision, error) {
	// Evaluate if the request IP matches the allow condition
	ipMatchesAllow, err := s.evaluator.EvaluateRaw(rule.Allow, req.IP)
	if err != nil {
		return nil, err
	}

	// In whitelist mode: matching the allow condition means access is granted
	if ipMatchesAllow {
		return s.createDecision(true, "allowed by rule: "+rule.Name, rule.Name), nil
	}

	// IP not in allow list means access is denied (secure by default)
	return s.createDecision(false, "not in allow list for rule: "+rule.Name, rule.Name), nil
}

// evaluateRuleDenyOnly evaluates a rule with only deny conditions (blacklist mode).
// In this mode, the rule acts as a blacklist: IPs that match the deny conditions are blocked.
// This is useful for blocking specific known-bad IPs while allowing all others.
//
// The logic flow:
//  1. Evaluate the deny condition against the request IP
//  2. If evaluation fails, propagate the error
//  3. If IP matches deny condition, return denied decision
//  4. If IP doesn't match, return allowed decision (not in deny list)
//
// (blacklist vs whitelist). The duplication is structural, not logical.
//
// (blacklist vs whitelist).
//
//nolint:dupl // Justified: See evaluateRuleAllowOnly. This is the opposite case
func (s *Service) evaluateRuleDenyOnly(
	rule *rules.Rule,
	req *models.Request,
) (*models.Decision, error) {
	// Evaluate if the request IP matches the deny condition
	ipMatchesDeny, err := s.evaluator.EvaluateRaw(rule.Deny, req.IP)
	if err != nil {
		return nil, err
	}

	// In blacklist mode: matching the deny condition means access is blocked
	if ipMatchesDeny {
		return s.createDecision(false, "denied by rule: "+rule.Name, rule.Name), nil
	}

	// IP not in deny list means access is allowed (permissive by default)
	return s.createDecision(true, "not in deny list for rule: "+rule.Name, rule.Name), nil
}

// createDecision is a helper to create a models.Decision with common fields
func (s *Service) createDecision(allowed bool, reason, ruleName string) *models.Decision {
	return &models.Decision{
		Allowed: allowed,
		Reason:  reason,
		Rule:    ruleName,
	}
}
