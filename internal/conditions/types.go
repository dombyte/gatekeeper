// Package conditions provides boolean condition parsing and evaluation for access control rules.
// It includes condition AST node types, parsing from YAML, and evaluation logic.
// This package enables complex boolean logic with AND, OR, NOT operators and IP list checks.
package conditions

// ConditionType represents the type of a condition node
type ConditionType string

const (
	// ConditionTypeAnd represents a logical AND operation
	ConditionTypeAnd ConditionType = "and"
	// ConditionTypeOr represents a logical OR operation
	ConditionTypeOr ConditionType = "or"
	// ConditionTypeNot represents a logical NOT operation
	ConditionTypeNot ConditionType = "not"
	// ConditionTypeIPList represents an IP list check
	ConditionTypeIPList ConditionType = "ip_list"
)

// Condition represents a boolean condition for allow/deny rule evaluation.
// It forms an Abstract Syntax Tree (AST) for complex boolean expressions.
type Condition struct {
	// Type is the type of condition (and, or, not, ip_list)
	Type ConditionType
	// For AND and OR: child conditions
	Conditions []Condition
	// For NOT: single child condition to invert
	Condition *Condition
	// For IP_LIST: the named IP list to check
	IPList string
}

// ConditionTree represents the parsed condition tree with a root condition.
// It provides a structured way to evaluate complex boolean expressions.
type ConditionTree struct {
	Root Condition
}
