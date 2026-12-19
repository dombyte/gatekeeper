package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
)

// maxPageSize bounds a deny page template: a page is sent with every deny.
const maxPageSize = 1 << 20

// ErrPageTooLarge is returned for a template file over 1 MiB.
var ErrPageTooLarge = errors.New("template file larger than 1 MiB")

// resolvePages makes the template paths of p absolute.
func resolvePages(p *DenyPage, resolve func(string) string) {
	p.Template = resolve(p.Template)
	for name, page := range p.Policies {
		page.Template = resolve(page.Template)
		p.Policies[name] = page
	}
}

// readPages reads the template files of p into their Text.
func readPages(file string, p *DenyPage) []error {
	var errs []error
	read := func(path string, page *Page) {
		if page.Template == "" {
			return
		}
		text, err := readTemplate(page.Template)
		if err != nil {
			errs = append(errs, &FieldError{File: file, Path: path, Problem: err.Error()})
		}
		page.Text = text
	}
	read("response.deny_page.template", &p.Page)
	for _, name := range slices.Sorted(maps.Keys(p.Policies)) {
		page := p.Policies[name]
		read("response.deny_page.policies."+name+".template", &page)
		p.Policies[name] = page
	}
	return errs
}

// readTemplate returns the content of the template file at path.
func readTemplate(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err // an *fs.PathError names the operation and the file
	}
	if info.Size() > maxPageSize {
		return "", fmt.Errorf("%s: %w", path, ErrPageTooLarge)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- template files are chosen by the operator
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// TemplateFiles returns the template files of the deny pages.
func (c *Config) TemplateFiles() []string {
	p := c.Response.DenyPage
	var out []string
	if p.Template != "" {
		out = append(out, p.Template)
	}
	for _, name := range slices.Sorted(maps.Keys(p.Policies)) {
		if t := p.Policies[name].Template; t != "" {
			out = append(out, t)
		}
	}
	return out
}

// denyPage checks the deny page settings and the request ID header.
func (v *validator) denyPage(file string) {
	c := v.cfg
	if c.Request.IDHeader != "" {
		v.headerName(file, "request.id_header", c.Request.IDHeader)
	}
	p := c.Response.DenyPage
	if p.Template == "" && len(p.Data) > 0 {
		v.addf(file, "response.deny_page.data", "needs response.deny_page.template")
	}
	for _, name := range slices.Sorted(maps.Keys(p.Policies)) {
		v.pageOverride(file, name, p.Policies[name], p.Template != "")
	}
}

// pageOverride checks the page of the policy name.
func (v *validator) pageOverride(file, name string, page Page, hasDefault bool) {
	path := "response.deny_page.policies." + name
	switch {
	case !v.hasPolicy(name):
		v.addf(file, path, "unknown policy %q", name)
	case page.Template == "" && !hasDefault:
		v.addf(file, path, "needs a template (here or in response.deny_page.template)")
	case page.Template == "" && len(page.Data) == 0:
		v.addf(file, path, "needs a template or data")
	}
}

// hasPolicy reports whether a policy is named name.
func (v *validator) hasPolicy(name string) bool {
	for _, p := range v.cfg.Policies {
		if p.Name == name {
			return true
		}
	}
	return false
}
