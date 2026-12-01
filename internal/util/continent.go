package util

import "strings"

// Continent codes as MaxMind DB files use them (continent.code): Africa, Antarctica,
// Asia, Europe, North America, Oceania, South America. A continent is packed into one
// byte, its position in continentCodes plus one, so 0 means unknown.
const continentCodes = "AFANASEUNAOCSA"

// continentCodeLen is the length of a continent code.
const continentCodeLen = 2

// ContinentCount is the number of continents; PackContinent returns 1 … ContinentCount.
const ContinentCount = len(continentCodes) / continentCodeLen

// PackContinent packs a continent code (EU); ok is false for anything else.
func PackContinent(code string) (packed uint8, ok bool) {
	if len(code) != continentCodeLen {
		return 0, false
	}
	for i := 0; i < len(continentCodes); i += continentCodeLen {
		if continentCodes[i:i+continentCodeLen] == code {
			return uint8(i/continentCodeLen + 1), true // #nosec G115 -- at most 7
		}
	}
	return 0, false
}

// UnpackContinent returns the code of a packed continent ("" for 0 or an invalid value).
func UnpackContinent(packed uint8) string {
	if packed == 0 || int(packed) > ContinentCount {
		return ""
	}
	i := int(packed-1) * continentCodeLen
	return continentCodes[i : i+continentCodeLen]
}

// ContinentList returns the codes, comma separated (for error messages).
func ContinentList() string {
	codes := make([]string, 0, ContinentCount)
	for i := 0; i < len(continentCodes); i += continentCodeLen {
		codes = append(codes, continentCodes[i:i+continentCodeLen])
	}
	return strings.Join(codes, ", ")
}
