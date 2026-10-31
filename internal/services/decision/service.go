package decision

import (
	"context"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/conditions"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/rules"
	"github.com/rs/zerolog/log"
)

// Service provides decision making functionality
type Service struct {
	rules     []*rules.Rule
	ipManager conditions.IPListChecker
	evaluator *conditions.Evaluator
}

// NewDecisionService creates a new decision service
func NewDecisionService(ruleConfigs []dynamic.Rule, ipManager conditions.IPListChecker) (*Service, error) {
	s := &Service{
		ipManager: ipManager,
		evaluator: conditions.NewEvaluator(ipManager),
	}

	// Parse rules
	s.rules = make([]*rules.Rule, len(ruleConfigs))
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
		s.rules[i] = rule
	}

	return s, nil
}

// ReloadRules reloads the rules from the provided configuration
func (s *Service) ReloadRules(ruleConfigs []dynamic.Rule) error {
	s.rules = make([]*rules.Rule, len(ruleConfigs))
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
			return err
		}
		s.rules[i] = rule
	}
	return nil
}

// EvaluateRequest evaluates a request and returns a decision
func (s *Service) EvaluateRequest(ctx context.Context, req *models.Request) (*models.Decision, error) {
	startTime := time.Now()

	// If no rules configured at all, allow
	if len(s.rules) == 0 {
		return &models.Decision{
			Allowed:          true,
			Reason:           "no rules configured",
			EvaluationTimeNS: time.Since(startTime).Nanoseconds(),
		}, nil
	}

	// Find matching rules and most specific in a single pass
	ruleList := rules.RuleList(s.rules)
	matchedRules := ruleList.Match(req.Host, req.Path)

	// Get most specific from matched rules (already computed in Match)
	var mostSpecific *rules.Rule
	if len(matchedRules) > 0 {
		mostSpecific = matchedRules[0]
		for _, r := range matchedRules[1:] {
			if r.Specificity > mostSpecific.Specificity {
				mostSpecific = r
			}
		}
	}

	// If no rules match, deny (secure by default)
	if mostSpecific == nil {
		return &models.Decision{
			Allowed:          false,
			Reason:           "no matching rules",
			MatchedRules:    []string{},
			EvaluationTimeNS: time.Since(startTime).Nanoseconds(),
		}, nil
	}

	// Get matched rule names
	matchedRuleNames := make([]string, len(matchedRules))
	for i, r := range matchedRules {
		matchedRuleNames[i] = r.Name
	}

	// Evaluate the most specific rule
	dec, err := s.evaluateRule(mostSpecific, req)
	if err != nil {
		return nil, err
	}

	dec.MatchedRules = matchedRuleNames
	dec.EvaluationTimeNS = time.Since(startTime).Nanoseconds()

	return dec, nil
}

// EvaluateIP evaluates an IP with host and path
func (s *Service) EvaluateIP(ctx context.Context, ip string, host, path string) (*models.Decision, error) {
	// Parse IP
	// Would parse IP here
	return nil, nil
}

// EvaluateRuleByName evaluates a request against a specific rule by name
// When using rule-name explicitly, we skip the from/path match check for performance
// and directly evaluate the rule's allow/deny conditions
func (s *Service) EvaluateRuleByName(ctx context.Context, ruleName string, req *models.Request) (*models.Decision, error) {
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
	log.Warn().Str("rule", rule.Name).Msg("rule has no allow or deny conditions")
	return &models.Decision{
		Allowed: false,
		Reason: "no conditions in rule: " + rule.Name,
		Rule:   rule.Name,
	}, nil
}

// evaluateRuleBothConditions evaluates a rule with both allow and deny conditions
func (s *Service) evaluateRuleBothConditions(rule *rules.Rule, req *models.Request) (*models.Decision, error) {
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

// applyAllowPrecedence applies allow-first precedence logic
func (s *Service) applyAllowPrecedence(allowMatch, denyMatch bool, rule *rules.Rule) (*models.Decision, error) {
	if allowMatch {
		return &models.Decision{
			Allowed: true,
			Reason: "allowed by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	if denyMatch {
		return &models.Decision{
			Allowed: false,
			Reason: "denied by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	return &models.Decision{
		Allowed: false,
		Reason: "no matching condition in rule: " + rule.Name,
		Rule:   rule.Name,
	}, nil
}

// applyDenyPrecedence applies deny-first precedence logic
func (s *Service) applyDenyPrecedence(allowMatch, denyMatch bool, rule *rules.Rule) (*models.Decision, error) {
	if denyMatch {
		return &models.Decision{
			Allowed: false,
			Reason: "denied by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	if allowMatch {
		return &models.Decision{
			Allowed: true,
			Reason: "allowed by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	return &models.Decision{
		Allowed: false,
		Reason: "no matching condition in rule: " + rule.Name,
		Rule:   rule.Name,
	}, nil
}

// evaluateRuleAllowOnly evaluates a rule with only allow conditions (whitelist mode)
func (s *Service) evaluateRuleAllowOnly(rule *rules.Rule, req *models.Request) (*models.Decision, error) {
	allowMatch, err := s.evaluator.Evaluate(rule.Allow, req.IP)
	if err != nil {
		return nil, err
	}
	if allowMatch {
		return &models.Decision{
			Allowed: true,
			Reason: "allowed by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	// Not in allow list -> deny everything else
	return &models.Decision{
		Allowed: false,
		Reason: "not in allow list for rule: " + rule.Name,
		Rule:   rule.Name,
	}, nil
}

// evaluateRuleDenyOnly evaluates a rule with only deny conditions (blacklist mode)
func (s *Service) evaluateRuleDenyOnly(rule *rules.Rule, req *models.Request) (*models.Decision, error) {
	denyMatch, err := s.evaluator.Evaluate(rule.Deny, req.IP)
	if err != nil {
		return nil, err
	}
	if denyMatch {
		return &models.Decision{
			Allowed: false,
			Reason: "denied by rule: " + rule.Name,
			Rule:   rule.Name,
		}, nil
	}
	// Not in deny list -> allow everything else
	return &models.Decision{
		Allowed: true,
		Reason: "not in deny list for rule: " + rule.Name,
		Rule:   rule.Name,
	}, nil
}
