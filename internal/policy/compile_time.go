package policy

import (
	"fmt"
	"time"

	"github.com/dombyte/gatekeeper/internal/config"
)

// timeParts compiles time.
func (c *compiler) timeParts(cond *config.Condition) ([]*node, error) {
	if cond.Time == nil {
		return nil, nil
	}
	n, err := c.timeNode(cond.Time)
	if err != nil {
		return nil, fmt.Errorf("time: %w", err)
	}
	return []*node{n}, nil
}

// timeNode compiles a time matcher: the zone, a weekday set and a bitset of the minutes
// of the day; an unset weekdays or hours matches every day or minute.
func (c *compiler) timeNode(t *config.TimeMatch) (*node, error) {
	zone, err := c.zone(t.Zone)
	if err != nil {
		return nil, err
	}
	n := &node{kind: kindTime, zone: zone}
	if n.days, err = weekdays(t.Weekdays); err != nil {
		return nil, err
	}
	if n.bits, err = minutes(t.Hours); err != nil {
		return nil, err
	}
	return n, nil
}

// weekdays returns the weekday bits of days and ranges; none means every day.
func weekdays(list config.StringList) (uint8, error) {
	if list == nil {
		return allWeekdays, nil
	}
	var days uint8
	for _, s := range list {
		d, err := config.ParseWeekdays(s)
		if err != nil {
			return 0, fmt.Errorf("weekdays %q: %w", s, err)
		}
		days |= d
	}
	return days, nil
}

// minutes returns the bitset of the minutes of the day in the ranges; none means the
// whole day. A range whose end is before its start runs over midnight.
func minutes(hours config.StringList) ([]uint64, error) {
	if hours == nil {
		return setMinutes(nil, 0, config.MinutesPerDay), nil
	}
	var bits []uint64
	for _, s := range hours {
		start, end, err := config.ParseHours(s)
		if err != nil {
			return nil, fmt.Errorf("hours %q: %w", s, err)
		}
		if end < start {
			bits = setMinutes(bits, start, config.MinutesPerDay)
			start = 0
		}
		bits = setMinutes(bits, start, end)
	}
	return bits, nil
}

// zone loads a time zone once per Compile.
func (c *compiler) zone(name string) (*time.Location, error) {
	if loc, ok := c.zones[name]; ok {
		return loc, nil
	}
	loc, err := config.LoadZone(name)
	if err != nil {
		return nil, err
	}
	c.zones[name] = loc
	return loc, nil
}

// setMinutes sets the bits of the minutes from start up to, not including, end.
func setMinutes(bits []uint64, start, end int) []uint64 {
	for m := start; m < end; m++ {
		bits = setBit(bits, m)
	}
	return bits
}
