package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/dombyte/gatekeeper/internal/util"
)

var (
	// ErrInvalid is wrapped by every problem with the configuration (see FieldError).
	ErrInvalid = errors.New("invalid configuration")
	// ErrEmpty is returned for a configuration file without content.
	ErrEmpty = errors.New("empty configuration file")
	// ErrTooLarge is returned for a configuration file over 16 MiB.
	ErrTooLarge = errors.New("configuration file too large")
)

// Defaults of the configuration; a value set in the file replaces them.
const (
	defaultListen       = ":8080"
	defaultAdminListen  = "127.0.0.1:9090"
	defaultReadTimeout  = 5 * time.Second
	defaultWriteTimeout = 5 * time.Second
	defaultIdleTimeout  = 60 * time.Second
	defaultMaxSizeMB    = 100
	defaultMaxAgeDays   = 30
	defaultMaxBackups   = 10
	defaultCacheDir     = "/var/lib/gatekeeper"
	defaultAllowStatus  = 200
	defaultDenyStatus   = 403
	defaultListMaxSize  = 64 << 20
	defaultRefresh      = time.Hour
	defaultFetchTimeout = 30 * time.Second
)

// FieldError is one problem with the configuration: the file, the path of the field in
// it and what is wrong.
type FieldError struct {
	// File is the configuration file.
	File string
	// Path is the field path, e.g. "policies.admin[0].allow.list".
	Path string
	// Problem says what is wrong.
	Problem string
}

func (e *FieldError) Error() string {
	parts := make([]string, 0, 3) //nolint:mnd // file, path, problem
	for _, p := range []string{e.File, e.Path, e.Problem} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ": ")
}

// Unwrap returns ErrInvalid.
func (e *FieldError) Unwrap() error { return ErrInvalid }

// MainFile is the layout of the main configuration file.
type MainFile struct {
	Version        int      `yaml:"version"`
	Server         Server   `yaml:"server"`
	Admin          Admin    `yaml:"admin"`
	Log            Log      `yaml:"log"`
	CacheDir       string   `yaml:"cache_dir"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	Request        Request  `yaml:"request"`
	Response       Response `yaml:"response"`
	GeoIP          GeoIP    `yaml:"geoip"`
	Sources        []Source `yaml:"sources"`
	SourceFile     `yaml:",inline"`
}

// SourceFile is the layout of a source file (and the policy part of the main file).
type SourceFile struct {
	Lists    map[string][]ListSource `yaml:"lists"`
	Policies map[string][]Rule       `yaml:"policies"`
	Clients  map[string]Client       `yaml:"clients"`
}

// Load reads the main file at path and its sources and returns the validated
// configuration. ${VAR} references in values are expanded with getenv; relative paths
// are resolved against the directory of the file they are in. All problems are returned
// together (errors.Join), each wrapping ErrInvalid. With problems beyond the main file's
// decoding, the Config is returned too: not to be applied, it only names the files the
// configuration refers to, so that they can be watched.
func Load(path string, getenv func(string) string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	main, err := readMain(abs, getenv)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg := newConfig(abs, main)
	b := &builder{
		cfg: cfg, lists: map[string]string{}, policies: map[string]string{},
		clients: map[string]string{},
	}
	cfg.TrustedProxies, b.errs = parseProxies(abs, main.TrustedProxies)
	b.merge(abs, &main.SourceFile)
	b.loadSources(abs, main.Sources, getenv)
	b.finish()
	b.errs = append(b.errs, readPages(abs, &cfg.Response.DenyPage)...)
	b.errs = append(b.errs, validate(cfg)...)
	if len(b.errs) > 0 {
		return cfg, fmt.Errorf("config: %w", errors.Join(b.errs...))
	}
	return cfg, nil
}

// AdminListen returns admin.listen of the main file at path for the healthcheck. A
// configuration that does not load must not make the running instance, which kept the
// last good one, unhealthy: only that value of the first document is read, without the
// checks of Load, and from the admin block alone when the file is no YAML. An unusable
// admin block gives the default address.
func AdminListen(path string, getenv func(string) string) string {
	data, err := os.ReadFile(path) // #nosec G304 -- chosen by the operator
	var doc yaml.Node
	if err == nil && yaml.Unmarshal(data, &doc) != nil {
		err = yaml.Unmarshal(adminBlock(data), &doc)
	}
	var admin Admin
	if err == nil && len(doc.Content) > 0 {
		decodeAdmin(doc.Content[0], &admin, getenv)
	}
	if admin.Listen == "" {
		return defaultAdminListen
	}
	return admin.Listen
}

// decodeAdmin decodes the admin key of the mapping root alone: a duplicate or broken key
// elsewhere would fail the decoding of the whole. Its problems are Load's to report.
func decodeAdmin(root *yaml.Node, admin *Admin, getenv func(string) string) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "admin" {
			continue
		}
		_ = expandNode(root.Content[i+1], getenv, "") // unset variables give ""
		_ = root.Content[i+1].Decode(admin)           //nolint:errcheck // see above
	}
}

// adminBlock returns the top-level admin key of data with the lines indented below it.
func adminBlock(data []byte) []byte {
	var block []byte
	for line := range bytes.Lines(bytes.TrimPrefix(data, []byte("\ufeff"))) {
		switch {
		case bytes.HasPrefix(line, []byte("admin:")):
			block = append(block, line...)
		case block == nil:
		case bytes.ContainsAny(line[:1], " \t#\r\n"):
			block = append(block, line...)
		default:
			return block
		}
	}
	return block
}

// readMain decodes the main file into the defaults and resolves its relative paths.
func readMain(path string, getenv func(string) string) (*MainFile, error) {
	n, err := readNode(path)
	if err != nil {
		return nil, err
	}
	m := defaultMain()
	if errs := decodeStrict(path, n, m, getenv); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	resolve := resolver(filepath.Dir(path))
	m.CacheDir = resolve(m.CacheDir)
	m.Log.File = resolve(m.Log.File)
	m.GeoIP = GeoIP{
		Country: resolve(m.GeoIP.Country), City: resolve(m.GeoIP.City),
		ASN: resolve(m.GeoIP.ASN),
	}
	for i := range m.Sources {
		m.Sources[i].Path = resolve(m.Sources[i].Path)
	}
	resolvePages(&m.Response.DenyPage, resolve)
	return m, nil
}

// defaultMain returns the main file with every default set.
func defaultMain() *MainFile {
	return &MainFile{
		Server: Server{
			Listen: defaultListen, ReadTimeout: Duration(defaultReadTimeout),
			WriteTimeout: Duration(defaultWriteTimeout), IdleTimeout: Duration(defaultIdleTimeout),
		},
		Admin: Admin{Listen: defaultAdminListen},
		Log: Log{
			Level: "info", Format: "json", IP: "full", Decisions: "deny",
			Rotate: Rotate{
				MaxSizeMB: defaultMaxSizeMB, MaxAgeDays: defaultMaxAgeDays,
				MaxBackups: defaultMaxBackups, Compression: "gzip",
			},
		},
		CacheDir: defaultCacheDir,
		Request:  Request{ClientIPHeader: "X-Forwarded-For"},
		Response: Response{AllowStatus: defaultAllowStatus, DenyStatus: defaultDenyStatus},
	}
}

// newConfig copies the settings of the main file into a Config.
func newConfig(path string, m *MainFile) *Config {
	return &Config{
		Version: m.Version, Server: m.Server, Admin: m.Admin, Log: m.Log,
		CacheDir: m.CacheDir, Request: m.Request, Response: m.Response, GeoIP: m.GeoIP,
		Files: []string{path},
	}
}

// builder merges the lists and policies of all files, remembering where each
// name was defined.
type builder struct {
	cfg                      *Config
	lists, policies, clients map[string]string
	errs                     []error
}

// loadSources reads every file of the sources (a file, or the YAML files of a
// directory), skipping the main file itself.
func (b *builder) loadSources(mainPath string, sources []Source, getenv func(string) string) {
	for i, s := range sources {
		files, isDir, err := sourceFiles(s.Path)
		if err != nil {
			b.errs = append(b.errs, &FieldError{
				File: mainPath,
				Path: indexPath("sources", i) + ".path", Problem: err.Error(),
			})
			b.cfg.SourceDirs = append(b.cfg.SourceDirs, s.Path) // watched until it appears
			continue
		}
		if isDir {
			b.cfg.SourceDirs = append(b.cfg.SourceDirs, s.Path)
		}
		for _, f := range files {
			if sameFile(f, mainPath) || slices.Contains(b.cfg.Files, f) {
				continue
			}
			b.loadSource(f, getenv)
		}
	}
}

// loadSource decodes one source file and merges it.
func (b *builder) loadSource(path string, getenv func(string) string) {
	b.cfg.Files = append(b.cfg.Files, path)
	n, err := readNode(path)
	if err != nil {
		b.errs = append(b.errs, err) // names the file already
		return
	}
	var f SourceFile
	if errs := decodeStrict(path, n, &f, getenv); len(errs) > 0 {
		b.errs = append(b.errs, errs...)
		return
	}
	b.merge(path, &f)
}

// sourceFiles returns the file at path, or the *.yaml/*.yml files of the directory at
// path in name order (not recursive, without hidden files).
func sourceFiles(path string) ([]string, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		return []string{path}, false, nil
	}
	files, err := yamlFilesIn(path)
	return files, true, err
}

// yamlFilesIn returns the regular *.yaml/*.yml files of dir that are not hidden, in name
// order (symbolic links are followed, as in Kubernetes ConfigMap volumes).
func yamlFilesIn(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if !util.IsYAMLName(e.Name()) {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if fi, err := os.Stat(full); err == nil && fi.Mode().IsRegular() {
			files = append(files, full)
		}
	}
	return files, nil // ReadDir sorts by name
}

// sameFile reports whether a and b are the same file, however they are spelled.
func sameFile(a, b string) bool {
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ai, bi)
}

// merge adds the lists, policies and clients of file f; a name defined twice is an error
// naming both files.
func (b *builder) merge(file string, f *SourceFile) {
	resolve := resolver(filepath.Dir(file))
	for _, name := range sortedKeys(f.Lists) {
		if b.claim(b.lists, "list", name, file, "lists."+name) {
			b.cfg.Lists = append(b.cfg.Lists, List{
				Name: name, File: file, Sources: resolveSources(f.Lists[name], resolve),
			})
		}
	}
	for _, name := range sortedKeys(f.Policies) {
		if b.claim(b.policies, "policy", name, file, "policies."+name) {
			b.cfg.Policies = append(b.cfg.Policies,
				Policy{Name: name, File: file, Rules: f.Policies[name]})
		}
	}
	for _, name := range sortedKeys(f.Clients) {
		if b.claim(b.clients, "client", name, file, "clients."+name) {
			c := f.Clients[name]
			c.Name, c.File = name, file
			b.cfg.Clients = append(b.cfg.Clients, c)
		}
	}
}

// claim records that file defines name, or reports the earlier definition.
func (b *builder) claim(seen map[string]string, kind, name, file, path string) bool {
	if name == "" {
		return true // reported by validation
	}
	if first, ok := seen[name]; ok {
		b.errs = append(b.errs, &FieldError{
			File: file, Path: path,
			Problem: fmt.Sprintf("%s %q is already defined in %s", kind, name, first),
		})
		return false
	}
	seen[name] = file
	return true
}

// finish sorts lists, policies and clients by name.
func (b *builder) finish() {
	slices.SortFunc(b.cfg.Lists, func(a, c List) int { return strings.Compare(a.Name, c.Name) })
	slices.SortFunc(b.cfg.Policies,
		func(a, c Policy) int { return strings.Compare(a.Name, c.Name) })
	slices.SortFunc(b.cfg.Clients,
		func(a, c Client) int { return strings.Compare(a.Name, c.Name) })
}

// resolveSources makes the file of every source absolute and applies the defaults.
func resolveSources(sources []ListSource, resolve func(string) string) []ListSource {
	out := slices.Clone(sources)
	for i := range out {
		out[i].File = resolve(out[i].File)
		if out[i].MaxSize == 0 {
			out[i].MaxSize = defaultListMaxSize
		}
		if out[i].URL == "" {
			continue
		}
		if out[i].Refresh == 0 {
			out[i].Refresh = Duration(defaultRefresh)
		}
		if out[i].Timeout == 0 {
			out[i].Timeout = Duration(defaultFetchTimeout)
		}
	}
	return out
}

// resolver returns a function that makes a relative path absolute below dir; "" stays.
func resolver(dir string) func(string) string {
	return func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
