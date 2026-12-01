package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

var (
	errScalar     = errors.New("expected a single value")
	errScalarList = errors.New("expected a value or a list of values")
)

// Byte size units; KB/MB/GB are decimal, KiB/MiB/GiB binary.
const (
	kilo = 1000
	kibi = 1024
)

// UnmarshalYAML reads a duration with a unit; a bare number is an error.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return lineError(n, errScalar)
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return lineError(n, fmt.Errorf("%q is no duration with a unit (30s, 5m, 6h)", n.Value))
	}
	*d = Duration(v)
	return nil
}

// UnmarshalYAML reads a size with a unit: B, KB, MB, GB, KiB, MiB, GiB.
func (s *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return lineError(n, errScalar)
	}
	v, err := parseByteSize(n.Value)
	if err != nil {
		return lineError(n, err)
	}
	*s = ByteSize(v)
	return nil
}

// parseByteSize parses a number followed by a unit.
func parseByteSize(s string) (int64, error) {
	units := []struct {
		suffix string
		factor int64
	}{
		{"KiB", kibi},
		{"MiB", kibi * kibi},
		{"GiB", kibi * kibi * kibi},
		{"KB", kilo},
		{"MB", kilo * kilo},
		{"GB", kilo * kilo * kilo},
		{"B", 1},
	}
	for _, u := range units {
		num, ok := strings.CutSuffix(s, u.suffix)
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(num), 10, 64)
		if err != nil || v < 0 || v > math.MaxInt64/u.factor {
			break
		}
		return v * u.factor, nil
	}
	return 0, fmt.Errorf("%q is no size with a unit (16MiB, 500KB)", s)
}

// UnmarshalYAML reads a single string or a list of strings.
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	values, err := scalars(n)
	if err != nil {
		return err
	}
	*l = values
	return nil
}

// UnmarshalYAML reads a single number or a list of numbers.
func (l *Uint32List) UnmarshalYAML(n *yaml.Node) error {
	values, err := scalars(n)
	if err != nil {
		return err
	}
	out := make(Uint32List, 0, len(values))
	for _, v := range values {
		num, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(v), "AS"), 10, 32)
		if err != nil {
			return lineError(n, fmt.Errorf("%q is no AS number", v))
		}
		out = append(out, uint32(num))
	}
	*l = out
	return nil
}

// scalars returns the value of a scalar node or the values of a list of scalars.
func scalars(n *yaml.Node) ([]string, error) {
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}, nil
	case yaml.SequenceNode:
		out := make([]string, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return nil, lineError(c, errScalarList)
			}
			out = append(out, c.Value)
		}
		return out, nil
	default:
		return nil, lineError(n, errScalarList)
	}
}

// UnmarshalYAML reads `always` or a map of matchers.
func (c *Condition) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Value != "always" {
			return lineError(n, fmt.Errorf("condition %q: expected always or a map", n.Value))
		}
		*c = Condition{Always: true}
		return nil
	}
	type plain Condition
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*c = Condition(p)
	return nil
}

// UnmarshalYAML reads `present`, `absent` or a map with one of the value matches.
func (h *HeaderMatch) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		switch n.Value {
		case "present":
			*h = HeaderMatch{Present: true}
		case "absent":
			*h = HeaderMatch{Absent: true}
		default:
			return lineError(n, fmt.Errorf(
				"header match %q: expected present, absent or a map", n.Value))
		}
		return nil
	}
	type plain HeaderMatch
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*h = HeaderMatch(p)
	return nil
}

// lineError adds the line of n to err.
func lineError(n *yaml.Node, err error) error {
	return fmt.Errorf("line %d: %w", n.Line, err)
}
