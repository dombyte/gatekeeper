package util

// Country codes (ISO 3166-1 alpha-2) are packed into two bytes, so a lookup table holds
// a uint16 and a set of countries is a small bitset.

// countryLetters is the number of letters per position of a code (A–Z).
const countryLetters = 26

// CountryCount is the number of possible codes; CountryIndex returns values below it.
const CountryCount = countryLetters * countryLetters

// PackCountry packs a code of two uppercase letters; ok is false for anything else.
func PackCountry(code string) (packed uint16, ok bool) {
	if len(code) != 2 || !isUpper(code[0]) || !isUpper(code[1]) {
		return 0, false
	}
	return uint16(code[0])<<8 | uint16(code[1]), true
}

// UnpackCountry returns the code of a packed value ("" for 0).
func UnpackCountry(packed uint16) string {
	if packed == 0 {
		return ""
	}
	return string([]byte{byte(packed >> 8), byte(packed)}) //nolint:mnd // high byte
}

// CountryIndex maps a packed code to 0 … CountryCount-1.
func CountryIndex(packed uint16) int {
	return int(byte(packed>>8)-'A')*countryLetters + int(byte(packed)-'A') //nolint:mnd // high byte
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
