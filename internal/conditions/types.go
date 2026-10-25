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

// Condition represents a boolean condition for allow/deny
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

// ConditionTree represents the parsed condition tree
type ConditionTree struct {
	Root Condition
}
