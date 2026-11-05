// Package conditions provides boolean condition parsing and evaluation for access control rules.
// It includes condition AST node types, parsing from YAML, and evaluation logic.
// This package enables complex boolean logic with AND, OR, NOT operators and IP list checks.
package conditions

import (
	"fmt"
	"strings"
)

// Parse parses a condition from YAML-like input and returns a condition AST.
// The input can be:
//   - A single ip_list string
//   - A list of ip_list strings (implicit OR)
//   - A map with "and", "or", or "not" keys
//   - A *Condition (already parsed, returned as-is)
//
// Parameters:
//   - input: The YAML-like input to parse (string, []interface{},
//     map[string]interface{}, or *Condition)
//
// Returns:
//   - *Condition: The parsed condition AST, or nil if input is nil/empty
//   - error: Error if parsing fails
func Parse(input interface{}) (*Condition, error) {
	if input == nil {
		return nil, nil
	}

	// If already a Condition pointer, return it directly
	if cond, ok := input.(*Condition); ok {
		return cond, nil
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

// parseStringCondition parses a string input as an IP list reference condition.
//
// Parameters:
//   - s: The IP list name as a string
//
// Returns:
//   - *Condition: A condition with Type=ConditionTypeIPList and the list name
//   - error: Always nil for this function
func parseStringCondition(s string) (*Condition, error) {
	return &Condition{
		Type:   ConditionTypeIPList,
		IPList: s,
	}, nil
}

// parseArrayCondition parses an array of items as conditions with implicit OR logic.
// If the array has a single item, it returns that item directly.
//
// Parameters:
//   - items: The array of condition inputs to parse
//
// Returns:
//   - *Condition: An OR condition with all parsed items as children, or the single parsed item
//   - error: Error if any item fails to parse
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

// parseConditionSlice parses a slice of interface{} items into Condition objects.
// It filters out nil conditions from the result.
//
// Parameters:
//   - items: The slice of input items to parse
//
// Returns:
//   - []Condition: The parsed conditions (excluding nil entries)
//   - error: Error if any item fails to parse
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

// parseMapCondition parses a map input with operator keys (and, or, not, ip_list).
//
// Parameters:
//   - m: The map to parse
//
// Returns:
//   - *Condition: The parsed condition based on the map keys
//   - error: Error if the map contains invalid condition syntax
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

// parseOperatorCondition parses an AND or OR operator with its child conditions.
//
// Parameters:
//   - condType: The condition type (ConditionTypeAnd or ConditionTypeOr)
//   - opName: The operator name for error messages ("AND" or "OR")
//   - input: The input to parse as child conditions
//
// Returns:
//   - *Condition: A condition with the specified type and parsed child conditions
//   - error: Error if parsing fails
func parseOperatorCondition(
	condType ConditionType,
	opName string,
	input interface{},
) (*Condition, error) {
	conditions, err := parseConditionList(input)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s conditions: %w", opName, err)
	}
	return &Condition{
		Type:       condType,
		Conditions: conditions,
	}, nil
}

// parseNOTCondition parses a NOT operator with its child condition.
//
// Parameters:
//   - input: The input to parse as the child condition to negate
//
// Returns:
//   - *Condition: A NOT condition with the parsed child condition
//   - error: Error if parsing fails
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

// parseIPListCondition parses a direct ip_list key from a map.
//
// Parameters:
//   - input: The value associated with the ip_list key (should be a string)
//
// Returns:
//   - *Condition: An IP list condition with the parsed list name
//   - error: Error if input is not a string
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

// parseGenericMapCondition handles maps with generic keys that aren't operator keys.
// It treats keys as IP list names when values are strings.
//
// Parameters:
//   - m: The map to parse
//
// Returns:
//   - *Condition: An IP list condition if a valid pattern is found
//   - error: Error if the map doesn't match any valid condition pattern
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

// parseConditionList parses a list or single item of conditions.
//
// Parameters:
//   - input: The input to parse ([]interface{} or a single interface{})
//
// Returns:
//   - []Condition: The parsed conditions
//   - error: Error if input is invalid or any item fails to parse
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
