package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	pathpkg "path"
	"slices"
	"strings"
	"time"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Limits checked by validation.
const (
	minRefresh     = time.Minute
	minStatusAllow = 200
	maxStatusAllow = 299
	minStatusDeny  = 400
	maxStatusDeny  = 599
)

// validator collects the problems of one configuration.
type validator struct {
	cfg  *Config
	errs []error
}

// add records a problem with the field at path of file.
func (v *validator) addf(file, path, format string, args ...any) {
	v.errs = append(v.errs, &FieldError{
		File: file, Path: path,
		Problem: fmt.Sprintf(format, args...),
	})
}

// validate checks every value of cfg and normalises hosts and paths of routes. It
// returns all problems.
func validate(cfg *Config) []error {
	v := &validator{cfg: cfg}
	main := cfg.Files[0]
	v.settings(main)
	v.logSettings(main)
	v.lists()
	v.policies()
	v.routes()
	return v.errs
}

// settings checks the listeners, statuses and headers of the main file.
func (v *validator) settings(file string) {
	c := v.cfg
	if c.Version != Version {
		v.addf(file, "version", "must be %d", Version)
	}
	v.nonEmpty(file, "server.listen", c.Server.Listen)
	v.nonEmpty(file, "admin.listen", c.Admin.Listen)
	v.timeouts(file)
	v.statuses(file)
	v.requestHeaders(file)
	if len(c.TrustedProxies) == 0 {
		v.addf(file, "trusted_proxies", "at least one proxy address or range is required")
	}
}

// timeouts checks the server timeouts.
func (v *validator) timeouts(file string) {
	c := v.cfg
	for path, d := range map[string]Duration{
		"server.read_timeout": c.Server.ReadTimeout, "server.write_timeout": c.Server.WriteTimeout,
		"server.idle_timeout": c.Server.IdleTimeout,
	} {
		if d <= 0 {
			v.addf(file, path, "must be > 0")
		}
	}
}

// statuses checks the response status codes.
func (v *validator) statuses(file string) {
	c := v.cfg
	if c.Response.AllowStatus < minStatusAllow || c.Response.AllowStatus > maxStatusAllow {
		v.addf(file, "response.allow_status", "must be 2xx (proxies allow only on 2xx)")
	}
	if c.Response.DenyStatus < minStatusDeny || c.Response.DenyStatus > maxStatusDeny {
		v.addf(file, "response.deny_status", "must be 4xx or 5xx")
	}
}

// requestHeaders checks the names of the forwarded headers.
func (v *validator) requestHeaders(file string) {
	c := v.cfg
	for path, h := range map[string]string{
		"request.client_ip_header": c.Request.ClientIPHeader,
		"request.host_header":      c.Request.HostHeader,
		"request.uri_header":       c.Request.URIHeader,
		"request.method_header":    c.Request.MethodHeader,
	} {
		v.headerName(file, path, h)
	}
}

// logSettings checks the log section and the cache directory.
func (v *validator) logSettings(file string) {
	l := v.cfg.Log
	v.oneOf(file, "log.level", l.Level, "debug", "info", "warn", "error")
	v.oneOf(file, "log.format", l.Format, "json", "console")
	v.oneOf(file, "log.ip", l.IP, "full", "truncate", "none")
	v.oneOf(file, "log.decisions", l.Decisions, "deny", "all", "none")
	v.oneOf(file, "log.rotate.compression", l.Rotate.Compression, "none", "gzip", "zstd")
	if l.Rotate.MaxSizeMB <= 0 || l.Rotate.MaxAgeDays < 0 || l.Rotate.MaxBackups < 0 {
		v.addf(file, "log.rotate", "max_size_mb must be > 0, max_age_days and max_backups >= 0")
	}
}

// lists checks every list and its sources.
func (v *validator) lists() {
	hasURL := false
	for _, l := range v.cfg.Lists {
		path := "lists." + l.Name
		v.name(l.File, path, l.Name)
		if len(l.Sources) == 0 {
			v.addf(l.File, path, "needs at least one source")
		}
		for i, s := range l.Sources {
			v.listSource(l.File, indexPath(path, i), s)
			hasURL = hasURL || s.URL != ""
		}
	}
	if hasURL && v.cfg.CacheDir == "" {
		v.addf(v.cfg.Files[0], "cache_dir", "is required for url sources")
	}
}

// listSource checks one source of a list.
func (v *validator) listSource(file, path string, s ListSource) {
	if s.MaxSize <= 0 {
		v.addf(file, path+".max_size", "must be > 0")
	}
	switch {
	case (s.File == "") == (s.URL == ""):
		v.addf(file, path, "needs exactly one of file and url")
	case s.File != "":
		if s.Refresh != 0 || s.Timeout != 0 || len(s.Headers) > 0 {
			v.addf(file, path, "refresh, timeout and headers are for url sources only")
		}
	default:
		v.urlSource(file, path, s)
	}
}

// urlSource checks the settings of a url source.
func (v *validator) urlSource(file, path string, s ListSource) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		v.addf(file, path+".url", "must be an https:// URL")
	}
	if time.Duration(s.Refresh) < minRefresh {
		v.addf(file, path+".refresh", "must be at least %s", minRefresh)
	}
	if s.Timeout <= 0 {
		v.addf(file, path+".timeout", "must be > 0")
	}
	for _, name := range sortedKeys(s.Headers) {
		v.headerName(file, path+".headers", name)
	}
}

// policies checks every policy and that `use` forms no cycle.
func (v *validator) policies() {
	byName := map[string]Policy{}
	for _, p := range v.cfg.Policies {
		byName[p.Name] = p
	}
	for _, p := range v.cfg.Policies {
		path := "policies." + p.Name
		v.name(p.File, path, p.Name)
		v.rules(p.File, path, p.Rules)
		if cycle := findCycle(p.Name, byName, nil); cycle != nil {
			v.addf(p.File, path, "use cycle: %s", strings.Join(cycle, " → "))
		}
	}
}

// findCycle returns the first `use` cycle reachable from name, or nil.
func findCycle(name string, byName map[string]Policy, stack []string) []string {
	if i := slices.Index(stack, name); i >= 0 {
		if i != 0 {
			return nil // a cycle that does not include the start is reported for its own policy
		}
		return append(slices.Clone(stack), name)
	}
	stack = append(stack, name)
	for _, r := range byName[name].Rules {
		if r.Use == "" {
			continue
		}
		if c := findCycle(r.Use, byName, stack); c != nil {
			return c
		}
	}
	return nil
}

// routes checks every route, normalises its hosts and paths and rejects two routes for
// the same host and path.
func (v *validator) routes() {
	seen := map[string]string{}
	for i := range v.cfg.Routes {
		r := &v.cfg.Routes[i]
		path := indexPath("routes", i)
		v.name(r.File, path+".name", r.Name)
		r.Host = v.hosts(r.File, path+".host", r.Host)
		r.Path = v.paths(r.File, path+".path", r.Path)
		if len(r.Rules) == 0 {
			v.addf(r.File, path+".rules", "needs at least one rule")
		}
		v.rules(r.File, path+".rules", r.Rules)
		for _, h := range r.Host {
			for _, p := range r.Path {
				key := h + p
				if other, ok := seen[key]; ok {
					v.addf(r.File, path, "host %q and path %q are also used by route %q",
						h, p, other)
				}
				seen[key] = r.Name
			}
		}
	}
}

// hosts lowercases the host patterns (default "*") and checks them.
func (v *validator) hosts(file, path string, hosts StringList) StringList {
	if len(hosts) == 0 {
		return StringList{"*"}
	}
	out := make(StringList, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		if !isHostPattern(h) {
			v.addf(file, path, "%q is no host name, *.domain or *", h)
		}
		out = append(out, h)
	}
	return out
}

// paths removes trailing slashes from the path prefixes (default "/") and checks them.
func (v *validator) paths(file, path string, paths StringList) StringList {
	if len(paths) == 0 {
		return StringList{"/"}
	}
	out := make(StringList, 0, len(paths))
	for _, p := range paths {
		if problem := v.pathProblem(p, false); problem != "" {
			v.addf(file, path, "%q %s", p, problem)
		}
		if p != "/" {
			p = strings.TrimRight(p, "/")
		}
		out = append(out, p)
	}
	return out
}

// pathProblem says why the path p written in the configuration could never match a
// request path, or "". Request paths are normalised (no query, parameters, empty, "."
// or ".." segments, no segment ending in a dot or a space, no trailing slash) and, with
// request.lowercase_paths, lowercase; a rule path in another form would never match.
// Prefixes MAY end with a slash (it is removed), exact paths not.
func (v *validator) pathProblem(p string, exact bool) string {
	switch {
	case !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#*\\%;"):
		return "must start with / and contain no ?, #, *, %, \\ or ;"
	case !isCleanPath(p, exact) || hasTrimmedSegment(p):
		return "is not a normalised path (no //, . or .. segments, no segment ending in . " +
			"or a space, no trailing slash): it would never match"
	case v.cfg.Request.LowercasePaths && strings.ToLower(p) != p:
		return "must be lowercase: request.lowercase_paths lowercases request paths"
	}
	return ""
}

// isCleanPath reports whether p is unchanged by path.Clean; a prefix (not exact) MAY
// also end with one slash.
func isCleanPath(p string, exact bool) bool {
	clean := pathpkg.Clean(p)
	return clean == p || !exact && clean+"/" == p
}

// hasTrimmedSegment reports a segment ending in a dot or a space: request paths with one
// are denied (Windows and IIS trim them), so a rule path with one never matches.
func hasTrimmedSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg != "" && (seg[len(seg)-1] == '.' || seg[len(seg)-1] == ' ') {
			return true
		}
	}
	return false
}

// rules checks a list of rules.
func (v *validator) rules(file, path string, rules []Rule) {
	for i := range rules {
		v.rule(file, indexPath(path, i), &rules[i])
	}
}

// rule checks one rule.
func (v *validator) rule(file, rp string, r *Rule) {
	if r.Name != "" {
		v.name(file, rp+".name", r.Name)
	}
	if countTrue(r.Allow != nil, r.Deny != nil, r.Use != "") != 1 {
		v.addf(file, rp, "needs exactly one of allow, deny and use")
	}
	switch {
	case r.Allow != nil:
		v.condition(file, rp+".allow", r.Allow)
	case r.Deny != nil:
		v.condition(file, rp+".deny", r.Deny)
	case r.Use != "" && !slices.ContainsFunc(v.cfg.Policies,
		func(p Policy) bool { return p.Name == r.Use }):
		v.addf(file, rp+".use", "unknown policy %q", r.Use)
	}
}

// countTrue returns how many of values are true.
func countTrue(values ...bool) int {
	n := 0
	for _, ok := range values {
		if ok {
			n++
		}
	}
	return n
}

// nonEmpty reports an empty value.
func (v *validator) nonEmpty(file, path, value string) {
	if value == "" {
		v.addf(file, path, "must not be empty")
	}
}

// oneOf reports a value that is not one of allowed.
func (v *validator) oneOf(file, path, value string, allowed ...string) {
	if !slices.Contains(allowed, value) {
		v.addf(file, path, "%q must be one of %s", value, strings.Join(allowed, ", "))
	}
}

// name reports a name that does not match namePattern.
func (v *validator) name(file, path, name string) {
	if !isName(name) {
		v.addf(file, path, "%q must be lowercase letters, digits, '.', '_' or '-'", name)
	}
}

// headerName reports an invalid HTTP header name.
func (v *validator) headerName(file, path, name string) {
	if name == "" || strings.ContainsFunc(name, func(r rune) bool {
		return r <= ' ' || r >= 0x7f || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r)
	}) {
		v.addf(file, path, "%q is no valid header name", name)
	}
}

// parseProxies parses the trusted proxies (addresses or CIDR ranges).
func parseProxies(file string, values []string) ([]netip.Prefix, []error) {
	out := make([]netip.Prefix, 0, len(values))
	var errs []error
	for i, s := range values {
		p, err := util.ParsePrefix(s)
		if err != nil {
			errs = append(errs, &FieldError{
				File: file, Path: indexPath("trusted_proxies", i), Problem: prefixProblem(s, err),
			})
			continue
		}
		out = append(out, p)
	}
	return out, errs
}

// prefixProblem describes why s is no valid address or range.
func prefixProblem(s string, err error) string {
	if errors.Is(err, util.ErrHostBits) {
		return err.Error()
	}
	return fmt.Sprintf("%q is no IP address or CIDR range", s)
}
