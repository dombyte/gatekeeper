package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// maxFileSize bounds a configuration file; anything larger is a mistake.
const maxFileSize = 16 << 20

// readNode parses the YAML file at path and returns its top-level node.
func readNode(path string) (*yaml.Node, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err // an *fs.PathError names the operation and the file
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("%s: %w", path, ErrTooLarge)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- configuration files are chosen by the operator
	if err != nil {
		return nil, err
	}
	n, err := parseDocument(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return n, nil
}

var (
	errDocuments = errors.New("a second YAML document (after ---) is not read: remove it")
	errCycle     = errors.New("a YAML alias refers to itself")
)

// parseDocument returns the top-level node of the one document in data. Further
// documents would be ignored and an alias inside its own anchor never ends when
// followed, so both are refused.
func parseDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, ErrEmpty
	} else if err != nil {
		return nil, err
	}
	if err := endOfStream(dec); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, ErrEmpty
	}
	if cyclic(doc.Content[0], map[*yaml.Node]bool{}) {
		return nil, errCycle
	}
	return doc.Content[0], nil
}

// endOfStream accepts only empty documents (a trailing ---) after the first one.
func endOfStream(dec *yaml.Decoder) error {
	for {
		var next yaml.Node
		if err := dec.Decode(&next); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if len(next.Content) > 0 && next.Content[0].ShortTag() != "!!null" {
			return errDocuments
		}
	}
}

// cyclic reports whether n reaches itself through aliases. done holds false for the
// nodes on the current path and true for the finished ones.
func cyclic(n *yaml.Node, done map[*yaml.Node]bool) bool {
	if finished, seen := done[n]; seen {
		return !finished
	}
	done[n] = false
	if n.Alias != nil && cyclic(n.Alias, done) {
		return true
	}
	for _, c := range n.Content {
		if cyclic(c, done) {
			return true
		}
	}
	done[n] = true
	return false
}

// decodeStrict checks n for unknown keys against out's type, expands ${VAR} references
// and decodes it into out. All problems are returned, each naming file and path.
func decodeStrict(file string, n *yaml.Node, out any, getenv func(string) string) []error {
	errs := unknownKeys(n, reflect.TypeOf(out), "")
	errs = append(errs, nullValues(n, "")...)
	errs = append(errs, expandNode(n, getenv, "")...)
	if err := n.Decode(out); err != nil {
		errs = append(errs, decodeErrors(err, n)...)
	}
	return inFile(file, errs)
}

// nullValues reports every explicit null value below n (a bare "key:", "key: ~" or
// "key: null"), with its field path. A null leaves the field unset, so a matcher written that
// way is silently dropped and a rule matches more than it reads
// (allow: {cidr: [10.0.0.0/8], list:} would allow the whole range). Fail closed by refusing
// it. It runs before ${VAR} expansion, so a value from a variable is handled by
// expandScalar instead; an explicit empty string ("") is quoted and stays a value.
func nullValues(n *yaml.Node, path string) []error {
	n = resolveAlias(n)
	switch n.Kind {
	case yaml.MappingNode:
		return nullMapValues(n, path)
	case yaml.SequenceNode:
		return nullSeqValues(n, path)
	case yaml.ScalarNode:
		return nullScalar(n, path)
	default:
		return nil
	}
}

// nullMapValues checks every value of mapping n; top-level x- keys (anchors) are skipped.
func nullMapValues(n *yaml.Node, path string) []error {
	var errs []error
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if path == "" && strings.HasPrefix(key.Value, "x-") {
			continue
		}
		errs = append(errs, nullValues(value, joinPath(path, key.Value))...)
	}
	return errs
}

// nullSeqValues checks every entry of sequence n.
func nullSeqValues(n *yaml.Node, path string) []error {
	var errs []error
	for i, c := range n.Content {
		errs = append(errs, nullValues(c, indexPath(path, i))...)
	}
	return errs
}

// nullScalar reports an explicit null scalar (a plain null token, not a quoted "").
func nullScalar(n *yaml.Node, path string) []error {
	if path == "" || n.Style != 0 || !isNullToken(n.Value) {
		return nil
	}
	return []error{&FieldError{Path: path, Problem: fmt.Sprintf(
		"has no value (line %d): remove the key or give it a value "+
			`(write "" for an empty string)`, n.Line)}}
}

// inFile sets the file of every FieldError in errs and wraps the others.
func inFile(file string, errs []error) []error {
	for i, err := range errs {
		var fe *FieldError
		if errors.As(err, &fe) {
			fe.File = file
			continue
		}
		errs[i] = &FieldError{File: file, Problem: err.Error()}
	}
	return errs
}

// decodeErrors splits a YAML decoding error into one error per problem, each with the
// path of the value it is about (the decoder reports only its position).
func decodeErrors(err error, root *yaml.Node) []error {
	var load *yaml.LoadErrors
	if !errors.As(err, &load) {
		return []error{err}
	}
	paths := map[[2]int]string{}
	valuePaths(root, "", paths)
	errs := make([]error, 0, len(load.Errors))
	for _, e := range load.Errors {
		path, ok := paths[[2]int{e.Mark.Line, e.Mark.Column}]
		if !ok {
			path = "line " + strconv.Itoa(e.Mark.Line)
		}
		errs = append(errs, &FieldError{
			Path: path, Problem: fmt.Sprintf("%s (line %d)", e.Message, e.Mark.Line),
		})
	}
	return errs
}

// valuePaths records the path of every value below n by its line and column.
func valuePaths(n *yaml.Node, path string, paths map[[2]int]string) {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			child, value := joinPath(path, n.Content[i].Value), n.Content[i+1]
			paths[[2]int{value.Line, value.Column}] = child
			valuePaths(value, child, paths)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			child := indexPath(path, i)
			paths[[2]int{c.Line, c.Column}] = child
			valuePaths(c, child, paths)
		}
	}
}

// unknownKeys returns an error for every mapping key below n that matches no field of t.
// Aliases are followed, merge keys (<<) are checked against t, and top-level keys
// starting with "x-" are free (a place for anchors). Type mismatches are left to Decode.
func unknownKeys(n *yaml.Node, t reflect.Type, path string) []error {
	n = resolveAlias(n)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if n.Kind == yaml.SequenceNode && t.Kind() == reflect.Slice {
		return unknownListKeys(n, t.Elem(), path)
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	switch t.Kind() {
	case reflect.Map:
		return unknownMapKeys(n, t.Elem(), path)
	case reflect.Struct:
		return unknownStructKeys(n, t, path)
	default:
		return nil
	}
}

// unknownListKeys checks every entry of list n against elem.
func unknownListKeys(n *yaml.Node, elem reflect.Type, path string) []error {
	var errs []error
	for i, c := range n.Content {
		errs = append(errs, unknownKeys(c, elem, indexPath(path, i))...)
	}
	return errs
}

// unknownMapKeys checks every value of mapping n against elem (any key is allowed).
func unknownMapKeys(n *yaml.Node, elem reflect.Type, path string) []error {
	var errs []error
	for i := 0; i+1 < len(n.Content); i += 2 {
		child := joinPath(path, n.Content[i].Value)
		errs = append(errs, unknownKeys(n.Content[i+1], elem, child)...)
	}
	return errs
}

// unknownStructKeys checks the keys of mapping n against the fields of struct t.
func unknownStructKeys(n *yaml.Node, t reflect.Type, path string) []error {
	fields := yamlFields(t)
	var errs []error
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		switch {
		case key.Value == "<<":
			errs = append(errs, mergedKeys(value, t, path)...)
		case path == "" && strings.HasPrefix(key.Value, "x-"):
		default:
			child := joinPath(path, key.Value)
			elem, ok := fields[key.Value]
			if !ok {
				errs = append(errs, &FieldError{
					Path: child, Problem: fmt.Sprintf("unknown key (line %d)", key.Line),
				})
				continue
			}
			errs = append(errs, unknownKeys(value, elem, child)...)
		}
	}
	return errs
}

// resolveAlias returns the node an alias points to, or n itself.
func resolveAlias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

// mergedKeys checks the mappings merged into a mapping of type t: one, or a list of them.
func mergedKeys(n *yaml.Node, t reflect.Type, path string) []error {
	n = resolveAlias(n)
	if n.Kind != yaml.SequenceNode {
		return unknownKeys(n, t, path)
	}
	var errs []error
	for _, c := range n.Content {
		errs = append(errs, unknownKeys(c, t, path)...)
	}
	return errs
}

// yamlFields maps the YAML keys of struct t (including inlined structs) to their types.
func yamlFields(t reflect.Type) map[string]reflect.Type {
	fields := map[string]reflect.Type{}
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		switch {
		case opts == "inline":
			for k, v := range yamlFields(f.Type) {
				fields[k] = v
			}
		case name != "" && name != "-":
			fields[name] = f.Type
		}
	}
	return fields
}

// joinPath returns the dotted path of key below path.
func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// indexPath returns the path of list entry i below path.
func indexPath(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}

// expandNode replaces ${VAR} references in the scalar values below n (not in keys) and
// returns an error, with the field path, for every variable that is unset or empty and
// has no default. A plain scalar is re-typed after the expansion, so "${PORT}" can fill
// a number.
func expandNode(n *yaml.Node, getenv func(string) string, path string) []error {
	var errs []error
	switch n.Kind {
	case yaml.ScalarNode:
		errs = expandScalar(n, getenv, path)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			errs = append(errs, expandNode(n.Content[i+1], getenv,
				joinPath(path, n.Content[i].Value))...)
		}
	default:
		for i, c := range n.Content {
			errs = append(errs, expandNode(c, getenv, indexPath(path, i))...)
		}
	}
	return errs
}

// expandScalar expands the value of the scalar node n (see expandNode).
func expandScalar(n *yaml.Node, getenv func(string) string, path string) []error {
	if badReference(n.Value) {
		return []error{&FieldError{Path: path, Problem: fmt.Sprintf(
			"malformed ${ (line %d): use ${VAR} or ${VAR:-default without $}, or $$ for a $",
			n.Line)}}
	}
	v, missing := expand(n.Value, getenv)
	errs := make([]error, 0, len(missing))
	for _, name := range missing {
		errs = append(errs, &FieldError{Path: path, Problem: fmt.Sprintf(
			"$%s is not set (line %d); write ${%s:-} for an optional value, or $$ for "+
				"a literal $", name, n.Line, name)})
	}
	if v != n.Value {
		n.Value = v
		if n.Style == 0 {
			// A plain scalar is re-typed after expansion so "${PORT}" can fill a number.
			// A value that would resolve to YAML null (null, ~, empty) must stay a string:
			// otherwise "${TOKEN}" with TOKEN=null would silently disable the admin token,
			// and an expanded matcher value would be dropped instead of validated.
			if isNullToken(v) {
				n.Tag = "!!str"
			} else {
				n.Tag = ""
			}
		}
	}
	return errs
}

// badReference reports a "${" that would not expand as it reads. os.Expand silently drops
// an unclosed or empty one ("${TOKEN" → "TOKEN") and ends a reference at the first "}",
// and a default is taken as written, so no "$" may be in it ("${A:-${B}}").
func badReference(s string) bool {
	const escaped = "\x00" // stands for "$$"; YAML text cannot hold it unescaped
	parts := strings.Split(strings.ReplaceAll(s, "$$", escaped), "${")
	for _, p := range parts[1:] {
		body, _, closed := strings.Cut(p, "}")
		if !closed || body == "" || strings.HasPrefix(body, ":-") ||
			strings.ContainsAny(body, "$"+escaped) {
			return true
		}
	}
	return false
}

// isNullToken reports whether s is a YAML scalar that resolves to null.
func isNullToken(s string) bool {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return true
	default:
		return false
	}
}

// expand replaces $VAR and ${VAR} with getenv(VAR); ${VAR:-default} uses default when
// VAR is unset or empty, and $$ is a literal $. It also returns the variables without a
// default that are unset or empty.
func expand(s string, getenv func(string) string) (string, []string) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var missing []string
	out := os.Expand(s, func(name string) string {
		if name == "$" {
			return "$"
		}
		name, def, hasDefault := strings.Cut(name, ":-")
		v := getenv(name)
		switch {
		case v != "":
			return v
		case hasDefault:
			return def
		}
		missing = append(missing, name)
		return ""
	})
	return out, missing
}
