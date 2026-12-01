package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Time of day limits.
const (
	daysPerWeek     = 7
	minutesPerHour  = 60
	hoursPerDay     = 24
	clockTextLength = len("15:04")
	decimal         = 10
)

// MinutesPerDay is the number of minutes of a day; ParseHours returns values up to it.
const MinutesPerDay = hoursPerDay * minutesPerHour

// weekdayNames are the names of the weekdays, from Sunday as in time.Weekday.
const weekdayNames = "sunmontuewedthufrisat"

// weekdayNameLength is the length of a weekday name.
const weekdayNameLength = 3

var (
	errWeekday = errors.New("no weekday (mon, tue, wed, thu, fri, sat, sun) or range (mon-fri)")
	errHours   = errors.New("no time range HH:MM-HH:MM (08:00-18:00)")
	errEmpty   = errors.New("start and end are equal (an empty range or a full day?)")
)

// LoadZone returns the location of a time zone name; empty is UTC. Local is refused: the
// zone of the host (UTC in the container) is no decision the configuration shows.
func LoadZone(name string) (*time.Location, error) {
	if name == "Local" {
		return nil, errors.New(`"Local" depends on the host; name the zone (Europe/Berlin)`)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("%q is no IANA time zone (Europe/Berlin)", name)
	}
	return loc, nil
}

// ParseWeekdays returns the days of a weekday (mon) or a range of weekdays (mon-fri, or
// fri-mon over the weekend), as bits by time.Weekday.
func ParseWeekdays(s string) (uint8, error) {
	from, to, isRange := strings.Cut(s, "-")
	first, ok := weekday(from)
	if !ok {
		return 0, errWeekday
	}
	last := first
	if isRange {
		if last, ok = weekday(to); !ok {
			return 0, errWeekday
		}
	}
	var days uint8
	for d := first; ; d = (d + 1) % daysPerWeek {
		days |= 1 << d
		if d == last {
			return days, nil
		}
	}
}

// weekday returns the time.Weekday of a lowercase three-letter name.
func weekday(name string) (time.Weekday, bool) {
	if len(name) != weekdayNameLength {
		return 0, false
	}
	i := strings.Index(weekdayNames, name)
	if i < 0 || i%weekdayNameLength != 0 {
		return 0, false
	}
	return time.Weekday(i / weekdayNameLength), true
}

// ParseHours returns the minutes of the day of a range HH:MM-HH:MM, the end excluded
// (24:00 is the end of the day). An end before the start runs over midnight: the
// caller wraps it.
func ParseHours(s string) (start, end int, err error) {
	from, to, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, errHours
	}
	start, ok1 := minuteOfDay(from)
	end, ok2 := minuteOfDay(to)
	switch {
	case !ok1 || !ok2 || start == MinutesPerDay:
		return 0, 0, errHours
	case start == end:
		return 0, 0, errEmpty
	}
	return start, end, nil
}

// minuteOfDay parses HH:MM (00:00 … 24:00) into minutes since midnight.
func minuteOfDay(s string) (int, bool) {
	if len(s) != clockTextLength || s[2] != ':' {
		return 0, false
	}
	h, ok1 := twoDigits(s[:2])
	m, ok2 := twoDigits(s[3:])
	if !ok1 || !ok2 || m >= minutesPerHour || h*minutesPerHour+m > MinutesPerDay {
		return 0, false
	}
	return h*minutesPerHour + m, true
}

// twoDigits parses two decimal digits (no sign, no space).
func twoDigits(s string) (int, bool) {
	if !isDigit(s[0]) || !isDigit(s[1]) {
		return 0, false
	}
	return int(s[0]-'0')*decimal + int(s[1]-'0'), true
}

// isDigit reports whether c is 0–9.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
