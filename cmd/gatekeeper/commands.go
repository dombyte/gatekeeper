package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/app"
)

// validateCommand checks the configuration and prints what it describes.
func (c *cli) validateCommand() *cobra.Command {
	return &cobra.Command{
		Use: "validate", Short: "Check the configuration and print policies and lists",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			r, err := app.Validate(c.options())
			if err != nil {
				return err
			}
			return printReport(c.stdout, r)
		},
	}
}

// printer writes formatted lines and keeps the first error.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// printReport writes the policies with their rules, the lists and the GeoIP databases.
func printReport(w io.Writer, r *app.Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) //nolint:mnd // column padding
	p := &printer{w: tw}
	p.printf("Files:\t%s\n\n", strings.Join(r.Config.Files, ", "))
	p.printf("POLICY\tRULES (first match wins, else deny)\n")
	for _, pol := range r.Policy.Policies() {
		rules := make([]string, 0, len(pol.Rules))
		for _, rule := range pol.Rules {
			rules = append(rules, rule.Action.String()+" "+rule.Name)
		}
		p.printf("%s\t%s\n", pol.Name, strings.Join(rules, ", "))
	}
	printLists(p, r)
	printClients(p, r)
	for _, g := range r.GeoIP {
		p.printf("\nGeoIP %s:\t%s (%s, %d networks, built %s)\n", g.Kind, g.Path,
			g.DatabaseType, g.Networks, g.BuildTime.Format("2006-01-02"))
	}
	for _, warn := range r.Warnings {
		p.printf("\nwarning: %s\n", warn)
	}
	p.printf("\nURL sources are not fetched by validate; use check for that.\n")
	if p.err != nil {
		return p.err
	}
	return tw.Flush()
}

// printLists writes the lists with their sizes and sources.
func printLists(p *printer, r *app.Report) {
	p.printf("\nLIST\tIPV4\tIPV6\tSOURCES\n")
	for _, l := range r.Config.Lists {
		built := r.Lists[l.Name]
		sources := r.Sources(l.Name)
		p.printf("%s\t%d\t%d\t%s\n", l.Name, built.Table.Size4(), built.Table.Size6(),
			strings.Join(sources, ", "))
	}
}

// printClients writes the clients of /decide with the policies they may ask for.
func printClients(p *printer, r *app.Report) {
	if len(r.Config.Clients) == 0 {
		return
	}
	p.printf("\nCLIENT\tPOLICIES\n")
	for _, c := range r.Config.Clients {
		p.printf("%s\t%s\n", c.Name, strings.Join(c.Policies, ", "))
	}
}

// checkCommand evaluates one request against the configuration.
func (c *cli) checkCommand() *cobra.Command {
	in := &api.CheckRequest{}
	var headers []string
	cmd := &cobra.Command{
		Use: "check", Short: "Evaluate one request (exit 0 allowed, 2 denied)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			in.Headers = map[string]string{}
			for _, h := range headers {
				k, v, ok := strings.Cut(h, "=")
				if !ok {
					return fmt.Errorf("--header %q: expected Name=value", h)
				}
				if _, twice := in.Headers[k]; twice {
					return fmt.Errorf("--header %s: given twice, only one value per name", k)
				}
				in.Headers[k] = v
			}
			out, err := app.Check(cmd.Context(), c.options(), in)
			if err != nil {
				return err
			}
			return c.printCheck(out)
		},
	}
	f := cmd.Flags()
	f.StringVar(&in.Policy, "policy", "", "policy to decide by, as in /verify/<policy> (required)")
	f.StringVar(&in.IP, "ip", "", "client IP address (required)")
	f.StringArrayVar(&headers, "header", nil, "request header Name=value (repeatable)")
	f.StringVar(&in.Time, "time", "",
		"time to decide at, RFC 3339 (2026-11-16T09:00:00+01:00); default now")
	for _, name := range []string{"policy", "ip"} {
		_ = cmd.MarkFlagRequired(name) //nolint:errcheck // the flags exist
	}
	return cmd
}

// printCheck writes the decision as JSON; a deny exits with code 2.
func (c *cli) printCheck(out api.CheckResponse) error {
	enc := json.NewEncoder(c.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	if !out.Allowed {
		return exitCodeError{code: exitDenied}
	}
	return nil
}
