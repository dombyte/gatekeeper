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
	if input == nil {
		return nil, nil
	}

	switch v := input.(type) {
	case string:
		return parseStringCondition(v)
	case []interface{}:
		return parseArrayCondition(v)
	case map[string]interface{}:
		return parseMapCondition(v)
	default:
		return nil, fmt.Errorf("unsupported condition type: %T", v)
	}
}

// parseStringCondition handles string input (ip_list reference)
func parseStringCondition(s string) (*Condition, error) {
	return &Condition{
		Type:   ConditionTypeIPList,
		IPList: s,
	}, nil
}

// parseArrayCondition handles array input (implicit OR)
func parseArrayCondition(items []interface{}) (*Condition, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) == 1 {
		return Parse(items[0])
	}

	conditions, err := parseConditionSlice(items)
	if err != nil {
		return nil, err
	}

	if len(conditions) == 0 {
		return nil, nil
	}
	if len(conditions) == 1 {
		return &conditions[0], nil
	}

	return &Condition{
		Type:       ConditionTypeOr,
		Conditions: conditions,
	}, nil
}

// parseConditionSlice parses a slice of interfaces into conditions
func parseConditionSlice(items []interface{}) ([]Condition, error) {
	conditions := make([]Condition, 0, len(items))
	for i, item := range items {
		cond, err := Parse(item)
		if err != nil {
			return nil, fmt.Errorf("failed to parse condition %d: %w", i, err)
		}
		if cond != nil {
			conditions = append(conditions, *cond)
		}
	}
	return conditions, nil
}

// parseMapCondition handles map input (operators or ip_list)
func parseMapCondition(m map[string]interface{}) (*Condition, error) {
	// Check for operator keys
	if andList, ok := m["and"]; ok {
		return parseOperatorCondition(ConditionTypeAnd, "AND", andList)
	}
	if orList, ok := m["or"]; ok {
		return parseOperatorCondition(ConditionTypeOr, "OR", orList)
	}
	if notCond, ok := m["not"]; ok {
		return parseNOTCondition(notCond)
	}
	if ipList, ok := m["ip_list"]; ok {
		return parseIPListCondition(ipList)
	}

	// Check for any other key that might be a condition type
	return parseGenericMapCondition(m)
}

// parseOperatorCondition handles AND/OR operators
func parseOperatorCondition(condType ConditionType, opName string, input interface{}) (*Condition, error) {
	conditions, err := parseConditionList(input)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s conditions: %w", opName, err)
	}
	return &Condition{
		Type:       condType,
		Conditions: conditions,
	}, nil
}

// parseNOTCondition handles NOT operator
func parseNOTCondition(input interface{}) (*Condition, error) {
	cond, err := Parse(input)
	if err != nil {
		return nil, fmt.Errorf("failed to parse NOT condition: %w", err)
	}
	return &Condition{
		Type:      ConditionTypeNot,
		Condition: cond,
	}, nil
}

// parseIPListCondition handles direct ip_list key
func parseIPListCondition(input interface{}) (*Condition, error) {
	ipListStr, ok := input.(string)
	if !ok {
		return nil, fmt.Errorf("ip_list must be a string")
	}
	return &Condition{
		Type:   ConditionTypeIPList,
		IPList: ipListStr,
	}, nil
}

// parseGenericMapCondition handles maps with generic keys
func parseGenericMapCondition(m map[string]interface{}) (*Condition, error) {
	for key, value := range m {
		lowerKey := strings.ToLower(key)
		if lowerKey == "and" || lowerKey == "or" || lowerKey == "not" {
			continue
		}
		if _, ok := value.(string); ok {
			return &Condition{
				Type:   ConditionTypeIPList,
				IPList: key,
			}, nil
		}
	}
	return nil, fmt.Errorf("invalid condition map: %v", m)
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
