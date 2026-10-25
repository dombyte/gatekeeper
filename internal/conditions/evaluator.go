package conditions

import (

	"fmt"
	"net/netip"
)

// IPListChecker is the interface for checking IP list membership
type IPListChecker interface {
	Contains(listName string, ip netip.Addr) bool
}

// Evaluator evaluates conditions against IP addresses
type Evaluator struct {
	ipManager IPListChecker
}

// NewEvaluator creates a new condition evaluator
func NewEvaluator(ipManager IPListChecker) *Evaluator {
	return &Evaluator{
		ipManager: ipManager,
	}
}

// Evaluate evaluates a condition against an IP address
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

// evaluateAND evaluates an AND condition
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

// evaluateOR evaluates an OR condition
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

// evaluateNOT evaluates a NOT condition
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

// evaluateIPList evaluates an IP list condition
func (e *Evaluator) evaluateIPList(listName string, ip netip.Addr) (bool, error) {
	if listName == "" {
		return false, fmt.Errorf("empty list name")
	}
	return e.ipManager.Contains(listName, ip), nil
}

// EvaluateRaw evaluates raw condition input (before parsing)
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
