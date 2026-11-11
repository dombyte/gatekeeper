package config

import "strings"

// maxSubdivisionLen is the longest subdivision part of an ISO 3166-2 code.
const maxSubdivisionLen = 3

// isName reports whether s is a valid name of a list, policy, route or rule: lowercase
// letters, digits, '.', '_' and '-', starting with a letter or digit.
func isName(s string) bool {
	if s == "" || !isLowerAlnum(s[0]) {
		return false
	}
	for i := range len(s) {
		if !isLowerAlnum(s[i]) && !strings.ContainsRune("._-", rune(s[i])) {
			return false
		}
	}
	return true
}

// isHostPattern reports whether s is "*", "*.domain" or a host name, in lowercase.
func isHostPattern(s string) bool {
	if s == "*" {
		return true
	}
	s = strings.TrimPrefix(s, "*.")
	if s == "" {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

// isLabel reports whether s is one label of a host name (letters, digits, '_' and '-',
// not starting or ending with '-').
func isLabel(s string) bool {
	if s == "" || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if !isLabelChar(s[i]) {
			return false
		}
	}
	return true
}

func isLabelChar(c byte) bool { return isLowerAlnum(c) || c == '-' || c == '_' }

// isCountry reports whether s is two uppercase letters.
func isCountry(s string) bool {
	return len(s) == 2 && isUpper(s[0]) && isUpper(s[1])
}

// isRegion reports whether s is an ISO 3166-2 code: country, '-', 1 to 3 uppercase
// letters or digits.
func isRegion(s string) bool {
	country, sub, ok := strings.Cut(s, "-")
	return ok && isCountry(country) && isSubdivision(sub)
}

// isSubdivision reports whether s is 1 to 3 uppercase letters or digits.
func isSubdivision(s string) bool {
	if s == "" || len(s) > maxSubdivisionLen {
		return false
	}
	for i := range len(s) {
		if !isUpper(s[i]) && (s[i] < '0' || s[i] > '9') {
			return false
		}
	}
	return true
}

// isMethod reports whether s is an HTTP method in uppercase letters.
func isMethod(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isUpper(s[i]) {
			return false
		}
	}
	return true
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

func isLowerAlnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
