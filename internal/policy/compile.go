package policy

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

var (
	// ErrCompile is wrapped by every compile error. The configuration is validated when
	// it is loaded, so these only appear for inputs that do not fit it (a missing list
	// table).
	ErrCompile = errors.New("policy: compile")
	// ErrMissingDependency is wrapped by the error for a nil dependency of Compile.
	ErrMissingDependency = errors.New("policy: missing dependency")
)

// Deps are what a snapshot looks up at evaluation time.
type Deps struct {
	// Geo provides the GeoIP data (it may hold no database).
	Geo GeoLookup
	// Clock gives the time for time matchers when a request names none.
	Clock util.Clock
}

// Compile builds a snapshot from the policies of cfg, the list tables by name and the
// GeoIP data: every policy is callable by its name, with the rules of the policies it
// uses inserted. Warnings are problems that do not stop the snapshot (a city name the
// database does not know), each reported once.
func Compile(cfg *config.Config, lists map[string]*bart.Lite, d Deps,
) (*Snapshot, []string, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "Geo", OK: d.Geo != nil},
		util.Requirement{Name: "Clock", OK: d.Clock != nil},
	); err != nil {
		return nil, nil, err
	}
	c := &compiler{
		lists: lists, geo: d.Geo, policies: map[string]config.Policy{},
		zones: map[string]*time.Location{},
		snap:  &Snapshot{byName: map[string]*Policy{}, geo: d.Geo, clock: d.Clock},
	}
	for _, p := range cfg.Policies {
		c.policies[p.Name] = p
	}
	for i := range cfg.Policies {
		if err := c.policy(i, &cfg.Policies[i]); err != nil {
			return nil, nil, err
		}
	}
	return c.snap, uniqueWarnings(c.warnings), nil
}

// uniqueWarnings drops repeated warnings: a policy used by many others is compiled once
// per use.
func uniqueWarnings(warnings []string) []string {
	seen := map[string]bool{}
	out := warnings[:0]
	for _, w := range warnings {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// compiler holds the state of one Compile.
type compiler struct {
	lists    map[string]*bart.Lite
	geo      GeoLookup
	policies map[string]config.Policy
	zones    map[string]*time.Location // loaded once per Compile
	snap     *Snapshot
	warnings []string
}

// policy compiles one callable policy and registers it by name.
func (c *compiler) policy(i int, cp *config.Policy) error {
	p := &Policy{Name: cp.Name, Index: i}
	if err := c.rules(p, cp.Rules, "", []string{cp.Name}); err != nil {
		return fmt.Errorf("%w: policy %q: %w", ErrCompile, cp.Name, err)
	}
	c.snap.policies = append(c.snap.policies, p)
	c.snap.byName[p.Name] = p
	return nil
}

// rules appends the flattened rules to p; prefix names the used policy they come from
// ("" for p's own rules) and stack holds the policies being expanded (cycle guard).
func (c *compiler) rules(p *Policy, rules []config.Rule, prefix string, stack []string) error {
	for pos, r := range rules {
		if r.Use != "" {
			if err := c.use(p, r.Use, stack); err != nil {
				return err
			}
			continue
		}
		rule, err := c.rule(r, ruleName(prefix, r.Name, pos+1))
		if err != nil {
			return err
		}
		p.Rules = append(p.Rules, rule)
	}
	return nil
}

// use expands the rules of the used policy name into p at the current position.
func (c *compiler) use(p *Policy, name string, stack []string) error {
	used, ok := c.policies[name]
	if !ok || slices.Contains(stack, name) {
		return fmt.Errorf("policy %q unknown or used in a cycle", name)
	}
	return c.rules(p, used.Rules, name, append(stack, name))
}

// ruleName returns the display name of a rule.
func ruleName(prefix, name string, pos int) string {
	switch {
	case prefix == "" && name != "":
		return name
	case prefix == "":
		return "#" + strconv.Itoa(pos)
	case name != "":
		return prefix + "/" + name
	default:
		return prefix + "#" + strconv.Itoa(pos)
	}
}

// rule compiles one allow or deny rule.
func (c *compiler) rule(r config.Rule, name string) (Rule, error) {
	action, cond := ActionAllow, r.Allow
	if r.Deny != nil {
		action, cond = ActionDeny, r.Deny
	}
	n, err := c.condition(cond)
	if err != nil {
		return Rule{}, fmt.Errorf("rule %s: %w", name, err)
	}
	rule := Rule{Name: name, Action: action, Index: c.snap.rules, cond: n}
	c.snap.rules++
	return rule, nil
}

// condition compiles a condition: always, or the AND of its matchers, cheapest first.
func (c *compiler) condition(cond *config.Condition) (*node, error) {
	if cond == nil || cond.Always {
		return &node{kind: kindAlways}, nil
	}
	parts, err := c.parts(cond)
	if err != nil {
		return nil, err
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return &node{kind: kindAll, children: parts}, nil
}

// parts compiles every matcher of cond, in order of cost.
func (c *compiler) parts(cond *config.Condition) ([]*node, error) {
	var parts []*node
	steps := []func(*config.Condition) ([]*node, error){
		c.headerParts, c.ipParts, c.timeParts, c.placeParts, c.locationParts, c.asnParts,
		c.logicParts,
	}
	for _, step := range steps {
		p, err := step(cond)
		if err != nil {
			return nil, err
		}
		parts = append(parts, p...)
	}
	return parts, nil
}

// headerParts compiles one node per header.
func (c *compiler) headerParts(cond *config.Condition) ([]*node, error) {
	names := make([]string, 0, len(cond.Header))
	for name := range cond.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]*node, 0, len(names))
	for _, name := range names {
		n, err := headerNode(http.CanonicalHeaderKey(name), cond.Header[name])
		if err != nil {
			return nil, fmt.Errorf("header %s: %w", name, err)
		}
		out = append(out, n)
	}
	return out, nil
}

// headerNode compiles the match of one header.
func headerNode(name string, h config.HeaderMatch) (*node, error) {
	n := &node{kind: kindHeader, header: name}
	switch {
	case h.Present:
		n.mode = headerPresent
		return n, nil
	case h.Absent:
		n.mode = headerAbsent
		return n, nil
	case h.Regex != "":
		res, err := compileRegexes([]string{h.Regex})
		n.mode, n.regexes = headerRegex, res
		return n, err
	}
	for _, m := range []struct {
		values config.StringList
		mode   uint8
	}{
		{h.Equals, headerEquals},
		{h.Prefix, headerPrefix},
		{h.Suffix, headerSuffix},
		{h.Contains, headerContains},
	} {
		if m.values != nil {
			n.mode, n.strs = m.mode, m.values
			return n, nil
		}
	}
	return nil, errors.New("no header match")
}

// ipParts compiles list and cidr.
func (c *compiler) ipParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.List != nil {
		n := &node{kind: kindLists}
		for _, name := range cond.List {
			t, ok := c.lists[name]
			if !ok {
				return nil, fmt.Errorf("list %q is not loaded", name)
			}
			n.tables = append(n.tables, t)
		}
		out = append(out, n)
	}
	if cond.CIDR != nil {
		t := new(bart.Lite)
		for _, s := range cond.CIDR {
			p, err := util.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("cidr %q: %w", s, err)
			}
			t.Insert(p)
		}
		out = append(out, &node{kind: kindCIDR, tables: []*bart.Lite{t}})
	}
	return out, nil
}

// logicParts compiles all, any and not.
func (c *compiler) logicParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	for _, group := range []struct {
		kind  kind
		conds []config.Condition
	}{{kindAll, cond.All}, {kindAny, cond.Any}} {
		if group.conds == nil {
			continue
		}
		n := &node{kind: group.kind}
		for i := range group.conds {
			ch, err := c.condition(&group.conds[i])
			if err != nil {
				return nil, err
			}
			n.children = append(n.children, ch)
		}
		out = append(out, n)
	}
	if cond.Not != nil {
		ch, err := c.condition(cond.Not)
		if err != nil {
			return nil, err
		}
		out = append(out, &node{kind: kindNot, children: []*node{ch}})
	}
	return out, nil
}

// compileRegexes compiles RE2 expressions.
func compileRegexes(exprs []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(exprs))
	for _, e := range exprs {
		re, err := regexp.Compile(e)
		if err != nil {
			return nil, fmt.Errorf("regex %q: %w", e, err)
		}
		out = append(out, re)
	}
	return out, nil
}
