// Package conditions provides boolean condition parsing and evaluation for access control rules.
// It includes condition AST node types, parsing from YAML, and evaluation logic.
// This package enables complex boolean logic with AND, OR, NOT operators and IP list checks.
package conditions

import (
	"fmt"
	"net/netip"

	"github.com/rs/zerolog"
)

// IPListChecker is the interface for checking IP list membership.
// Implementations check whether a given IP address is contained in a named list.
type IPListChecker interface {
	// Contains checks if an IP address is in the specified list.
	Contains(listName string, ip netip.Addr) bool
}

// Evaluator evaluates boolean conditions against IP addresses.
// It supports AND, OR, NOT operators and IP list membership checks.
type Evaluator struct {
	// ipManager provides IP list lookup functionality
	ipManager IPListChecker
	// logger is used for logging evaluation errors and debug information
	logger zerolog.Logger
}

// SetLogger sets the logger for the evaluator.
func (e *Evaluator) SetLogger(logger zerolog.Logger) {
	e.logger = logger
}

// NewEvaluator creates a new condition evaluator.
// It accepts an IPListChecker for IP list lookups.
//
// Parameters:
//   - ipManager: The IP list checker implementation for IP lookups
//
// Returns:
//   - *Evaluator: A new evaluator instance ready to evaluate conditions
func NewEvaluator(ipManager IPListChecker) *Evaluator {
	return &Evaluator{
		ipManager: ipManager,
	}
}

// Evaluate evaluates a condition against an IP address.
// It recursively evaluates the condition tree based on the condition type.
//
// Parameters:
//   - cond: The condition to evaluate (may be nil)
//   - ip: The IP address to evaluate against
//
// Returns:
//   - bool: The result of the condition evaluation
//   - error: Error if evaluation fails (e.g., unknown condition type)
func (e *Evaluator) Evaluate(cond *Condition, ip netip.Addr) (bool, error) {
	if cond == nil {
		return false, nil
	}

	switch cond.Type {
	case ConditionTypeAnd:
		return e.evaluateAND(cond.Conditions, ip)
	case ConditionTypeOr:
		return e.evaluateOR(cond.Conditions, ip)
	case ConditionTypeNot:
		return e.evaluateNOT(cond.Condition, ip)
	case ConditionTypeIPList:
		return e.evaluateIPList(cond.IPList, ip)
	default:
		return false, fmt.Errorf("unknown condition type: %s", cond.Type)
	}
}

// evaluateAND evaluates an AND condition.
// Returns true if all child conditions evaluate to true, false otherwise (short-circuit).
func (e *Evaluator) evaluateAND(conditions []Condition, ip netip.Addr) (bool, error) {
	for _, cond := range conditions {
		result, err := e.Evaluate(&cond, ip)
		if err != nil {
			return false, err
		}
		if !result {
			return false, nil
		}
	}
	return true, nil
}

// evaluateOR evaluates an OR condition.
// Returns true if any child condition evaluates to true, false otherwise (short-circuit).
func (e *Evaluator) evaluateOR(conditions []Condition, ip netip.Addr) (bool, error) {
	for _, cond := range conditions {
		result, err := e.Evaluate(&cond, ip)
		if err != nil {
			return false, err
		}
		if result {
			return true, nil
		}
	}
	return false, nil
}

// evaluateNOT evaluates a NOT condition.
// Returns the negation of the child condition's evaluation result.
func (e *Evaluator) evaluateNOT(cond *Condition, ip netip.Addr) (bool, error) {
	if cond == nil {
		return true, nil // NOT nil = true
	}
	result, err := e.Evaluate(cond, ip)
	if err != nil {
		return false, err
	}
	return !result, nil
}

// evaluateIPList evaluates an IP list condition.
// Returns true if the IP is contained in the specified list.
//
// Parameters:
//   - listName: The name of the IP list to check
//   - ip: The IP address to check
//
// Returns:
//   - bool: True if the IP is in the list, false otherwise
//   - error: Error if listName is empty
func (e *Evaluator) evaluateIPList(listName string, ip netip.Addr) (bool, error) {
	if listName == "" {
		return false, fmt.Errorf("empty list name")
	}
	return e.ipManager.Contains(listName, ip), nil
}

// EvaluateRaw evaluates raw condition input by first parsing it.
// This is a convenience method that combines parsing and evaluation.
//
// Parameters:
//   - input: The raw YAML-like condition input
//   - ip: The IP address to evaluate against
//
// Returns:
//   - bool: The result of the condition evaluation
//   - error: Error if parsing or evaluation fails
func (e *Evaluator) EvaluateRaw(input interface{}, ip netip.Addr) (bool, error) {
	cond, err := Parse(input)
	if err != nil {
		return false, err
	}
	if cond == nil {
		return false, nil
	}
	return e.Evaluate(cond, ip)
}
