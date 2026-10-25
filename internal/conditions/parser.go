package conditions

import (

	"fmt"
	"strings"
)

// Parse parses a condition from YAML-like input
// The input can be:
// - A single ip_list string
// - A list of ip_list strings (implicit OR)
// - A map with "and", "or", or "not" keys
func Parse(input interface{}) (*Condition, error) {
	switch v := input.(type) {
	case nil:
		return nil, nil
	case string:
		// Single ip_list reference
		return &Condition{
			Type:   ConditionTypeIPList,
			IPList: v,
		}, nil
	case []interface{}:
		// List of conditions (implicit OR)
		if len(v) == 0 {
			return nil, nil
		}
		if len(v) == 1 {
			return Parse(v[0])
		}
		// Parse each element
		conditions := make([]Condition, len(v))
		for i, item := range v {
			cond, err := Parse(item)
			if err != nil {
				return nil, fmt.Errorf("failed to parse condition %d: %w", i, err)
			}
			if cond != nil {
				conditions[i] = *cond
			}
		}
		// If we have multiple conditions, create an OR node
		if len(conditions) > 1 {
			return &Condition{
				Type:       ConditionTypeOr,
				Conditions: conditions,
			}, nil
		}
		if len(conditions) == 1 {
			return &conditions[0], nil
		}
		return nil, nil
	case map[string]interface{}:
		// Check for operator keys
		if andList, ok := v["and"]; ok {
			// AND operator
			conditions, err := parseConditionList(andList)
			if err != nil {
				return nil, fmt.Errorf("failed to parse AND conditions: %w", err)
			}
			return &Condition{
				Type:       ConditionTypeAnd,
				Conditions: conditions,
			}, nil
		}
		if orList, ok := v["or"]; ok {
			// OR operator
			conditions, err := parseConditionList(orList)
			if err != nil {
				return nil, fmt.Errorf("failed to parse OR conditions: %w", err)
			}
			return &Condition{
				Type:       ConditionTypeOr,
				Conditions: conditions,
			}, nil
		}
		if notCond, ok := v["not"]; ok {
			// NOT operator
			cond, err := Parse(notCond)
			if err != nil {
				return nil, fmt.Errorf("failed to parse NOT condition: %w", err)
			}
			return &Condition{
				Type:      ConditionTypeNot,
				Condition: cond,
			}, nil
		}
		if ipList, ok := v["ip_list"]; ok {
			// Direct ip_list key
			ipListStr, ok := ipList.(string)
			if !ok {
				return nil, fmt.Errorf("ip_list must be a string")
			}
			return &Condition{
				Type:   ConditionTypeIPList,
				IPList: ipListStr,
			}, nil
		}
		// Check for any other key that might be a condition type
		for key, value := range v {
			lowerKey := strings.ToLower(key)
			if lowerKey == "and" || lowerKey == "or" || lowerKey == "not" {
				continue // Already handled above
			}
			// Assume it's an ip_list if it's the only key
			if _, ok := value.(string); ok {
				return &Condition{
					Type:   ConditionTypeIPList,
					IPList: key,
				}, nil
			}
		}
		return nil, fmt.Errorf("invalid condition map: %v", v)
	default:
		return nil, fmt.Errorf("unsupported condition type: %T", v)
	}
}

// parseConditionList parses a list of conditions
func parseConditionList(input interface{}) ([]Condition, error) {
	var items []interface{}

	switch v := input.(type) {
	case []interface{}:
		items = v
	case interface{}:
		// Single item, wrap in slice
		items = []interface{}{v}
	default:
		return nil, fmt.Errorf("expected list or single item, got %T", input)
	}

	conditions := make([]Condition, 0, len(items))
	for i, item := range items {
		cond, err := Parse(item)
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		if cond != nil {
			conditions = append(conditions, *cond)
		}
	}

	return conditions, nil
}

// Normalize converts implicit OR (list of ip_list items) to explicit OR condition
func Normalize(input interface{}) (*Condition, error) {
	cond, err := Parse(input)
	if err != nil {
		return nil, err
	}

	if cond == nil {
		return nil, nil
	}

	// Already normalized
	if cond.Type == ConditionTypeAnd || cond.Type == ConditionTypeOr || cond.Type == ConditionTypeNot {
		return cond, nil
	}

	// If it's a single ip_list, no normalization needed
	if cond.Type == ConditionTypeIPList {
		return cond, nil
	}

	return cond, nil
}
