package policy

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

// ErrCompile is wrapped by every compile error. The configuration is validated when it
// is loaded, so these only appear for inputs that do not fit it (a missing list table).
var ErrCompile = errors.New("policy: compile")

// Compile builds a snapshot from the routes and policies of cfg, the list tables by name
// and the GeoIP data. Warnings are problems that do not stop the snapshot (a city name
// the database does not know).
func Compile(cfg *config.Config, lists map[string]*bart.Lite, geo GeoLookup,
) (*Snapshot, []string, error) {
	c := &compiler{
		lists: lists, geo: geo, policies: map[string]config.Policy{},
		snap: &Snapshot{
			byName: map[string]*Route{}, geo: geo,
			index: routeIndex{exact: map[string]*bucket{}, wildcard: map[string]*bucket{}},
		},
	}
	for _, p := range cfg.Policies {
		c.policies[p.Name] = p
	}
	for i := range cfg.Routes {
		if err := c.route(i, &cfg.Routes[i]); err != nil {
			return nil, nil, err
		}
	}
	return c.snap, c.warnings, nil
}

// compiler holds the state of one Compile.
type compiler struct {
	lists    map[string]*bart.Lite
	geo      GeoLookup
	policies map[string]config.Policy
	snap     *Snapshot
	warnings []string
}

// route compiles one route and registers it in the index.
func (c *compiler) route(i int, cr *config.Route) error {
	rt := &Route{Name: cr.Name, Index: i, Hosts: cr.Host, Paths: cr.Path}
	if err := c.rules(rt, cr.Rules, "", nil); err != nil {
		return fmt.Errorf("%w: route %q: %w", ErrCompile, cr.Name, err)
	}
	c.snap.routes = append(c.snap.routes, rt)
	c.snap.byName[rt.Name] = rt
	for _, h := range cr.Host {
		for _, p := range cr.Path {
			c.snap.index.add(h, p, rt)
		}
	}
	return nil
}

// rules appends the flattened rules to rt; prefix names the policy they come from and
// stack holds the policies being expanded (cycle guard).
func (c *compiler) rules(rt *Route, rules []config.Rule, prefix string, stack []string) error {
	for pos, r := range rules {
		if r.Use != "" {
			if err := c.use(rt, r.Use, stack); err != nil {
				return err
			}
			continue
		}
		rule, err := c.rule(r, ruleName(prefix, r.Name, pos+1))
		if err != nil {
			return err
		}
		rt.Rules = append(rt.Rules, rule)
	}
	return nil
}

// use expands the rules of a policy at the current position.
func (c *compiler) use(rt *Route, name string, stack []string) error {
	p, ok := c.policies[name]
	if !ok || slices.Contains(stack, name) {
		return fmt.Errorf("policy %q unknown or used in a cycle", name)
	}
	return c.rules(rt, p.Rules, name, append(stack, name))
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
		c.requestParts, c.headerParts, c.ipParts, c.geoParts, c.logicParts,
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

// requestParts compiles method and the path matchers.
func (c *compiler) requestParts(cond *config.Condition) ([]*node, error) {
	var out []*node
	if cond.Method != nil {
		out = append(out, &node{kind: kindMethod, strs: cond.Method})
	}
	if cond.PathExact != nil {
		out = append(out, &node{kind: kindPathExact, strs: cond.PathExact})
	}
	if cond.Path != nil {
		out = append(out, &node{kind: kindPath, strs: trimSlashes(cond.Path)})
	}
	if cond.PathRegex != nil {
		res, err := compileRegexes(cond.PathRegex)
		if err != nil {
			return nil, err
		}
		out = append(out, &node{kind: kindPathRegex, regexes: res})
	}
	return out, nil
}

// trimSlashes removes trailing slashes from path prefixes ("/" stays).
func trimSlashes(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		if p != "/" {
			p = strings.TrimRight(p, "/")
		}
		out[i] = p
	}
	return out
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
	case h.Absent:
		n.mode = headerAbsent
	case h.Equals != nil:
		n.mode, n.strs = headerEquals, h.Equals
	case h.Prefix != nil:
		n.mode, n.strs = headerPrefix, h.Prefix
	default:
		res, err := compileRegexes([]string{h.Regex})
		if err != nil {
			return nil, err
		}
		n.mode, n.regexes = headerRegex, res
	}
	return n, nil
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
