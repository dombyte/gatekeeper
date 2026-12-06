// Package config loads the gatekeeper configuration: the main YAML file and the source
// files it lists, decoded strictly, with ${VAR} expansion, relative paths resolved and
// every value validated. The result is a read-only Config; reloading means loading again.
package config

import (
	"net/netip"
	"time"
)

// Version is the only supported format version.
const Version = 1

// Config is the complete, validated configuration. Lists and policies are sorted by
// name.
type Config struct {
	// Version is the format version (always 1).
	Version int
	// Server configures the public listener.
	Server Server
	// Admin configures the admin listener.
	Admin Admin
	// Log configures logging.
	Log Log
	// CacheDir holds the last good copy of every remote list.
	CacheDir string
	// TrustedProxies are the peers allowed to ask for decisions.
	TrustedProxies []netip.Prefix
	// Request names the client IP header.
	Request Request
	// Response sets the status codes.
	Response Response
	// GeoIP holds the paths of the MaxMind DB files.
	GeoIP GeoIP
	// Lists are the IP lists of all files.
	Lists []List
	// Policies are the named rule blocks of all files.
	Policies []Policy
	// Clients are the programs that may ask for decisions on /decide/<policy>.
	Clients []Client
	// Files are all configuration files read, the main file first.
	Files []string
	// SourceDirs are the directories listed in sources.
	SourceDirs []string
}

// Server configures the public listener.
type Server struct {
	Listen       string   `yaml:"listen"`
	ReadTimeout  Duration `yaml:"read_timeout"`
	WriteTimeout Duration `yaml:"write_timeout"`
	IdleTimeout  Duration `yaml:"idle_timeout"`
}

// Admin configures the admin listener.
type Admin struct {
	Listen string `yaml:"listen"`
	// Token, when set, is required as a bearer token on every admin endpoint but /health.
	Token string `yaml:"token"`
}

// Log configures logging.
type Log struct {
	Level     string `yaml:"level"`
	Format    string `yaml:"format"`
	File      string `yaml:"file"`
	Rotate    Rotate `yaml:"rotate"`
	IP        string `yaml:"ip"`
	Decisions string `yaml:"decisions"`
}

// Rotate configures the rotation of the log file.
type Rotate struct {
	MaxSizeMB   int    `yaml:"max_size_mb"`
	MaxAgeDays  int    `yaml:"max_age_days"`
	MaxBackups  int    `yaml:"max_backups"`
	Compression string `yaml:"compression"`
}

// Request names the headers the proxy sets on the auth request.
type Request struct {
	// ClientIPHeader carries the client address of the original request.
	ClientIPHeader string `yaml:"client_ip_header"`
	// IDHeader, when set, carries the proxy's request ID: the reference shown on the deny
	// page and logged as ref.
	IDHeader string `yaml:"id_header"`
}

// Response sets the status codes of decisions and the deny page.
type Response struct {
	AllowStatus int      `yaml:"allow_status"`
	DenyStatus  int      `yaml:"deny_status"`
	DenyPage    DenyPage `yaml:"deny_page"`
}

// DenyPage is the optional HTML page of a deny: a default page and pages per policy.
type DenyPage struct {
	// Page is the default page; without a template a deny has the plain text body.
	Page `yaml:",inline"`
	// Policies override the template or data for the policies named by their keys.
	Policies map[string]Page `yaml:"policies"`
}

// Page is an html/template file and the values its template sees as .Data.
type Page struct {
	// Template is the path of the template file.
	Template string `yaml:"template"`
	// Data are free values for the template.
	Data map[string]string `yaml:"data"`
	// Text is the content of the template file, read by Load.
	Text string `yaml:"-"`
}

// GeoIP holds the optional paths of the MaxMind DB files.
type GeoIP struct {
	Country string `yaml:"country"`
	City    string `yaml:"city"`
	ASN     string `yaml:"asn"`
}

// Source is a file or directory with lists and policies.
type Source struct {
	Path string `yaml:"path"`
}

// List is a named IP list.
type List struct {
	// Name is the list name.
	Name string
	// File is the configuration file that defines the list.
	File string
	// Sources are the list's sources; their entries are merged.
	Sources []ListSource
}

// ListSource is one source of a list: exactly one of File and URL is set.
type ListSource struct {
	File    string            `yaml:"file"`
	URL     string            `yaml:"url"`
	MaxSize ByteSize          `yaml:"max_size"`
	Refresh Duration          `yaml:"refresh"`
	Timeout Duration          `yaml:"timeout"`
	Headers map[string]string `yaml:"headers"`
}

// Policy is a named list of rules. The reverse proxy asks for a decision by a policy's
// name (/verify/<name>); `use` inserts its rules into another policy.
type Policy struct {
	// Name is the policy name.
	Name string
	// File is the configuration file that defines the policy.
	File string
	// Rules are the policy's rules in order.
	Rules []Rule
}

// Client is a program that asks for decisions on /decide/<policy> with a bearer token.
// Only the token's SHA-256 is configured: a configuration that is read by someone else
// does not give away the token.
type Client struct {
	// Name is the client name, shown in logs.
	Name string `yaml:"-"`
	// File is the configuration file that defines the client.
	File string `yaml:"-"`
	// Token is the SHA-256 of the client's token, 64 hex digits; never the token itself.
	Token string `yaml:"token"`
	// Policies are the policies the client may ask for.
	Policies StringList `yaml:"policies"`
}

// Rule is one rule: exactly one of Allow, Deny and Use is set.
type Rule struct {
	Name  string     `yaml:"name"`
	Allow *Condition `yaml:"allow"`
	Deny  *Condition `yaml:"deny"`
	Use   string     `yaml:"use"`
}

// Condition is `always` or a map of matchers that must all match.
type Condition struct {
	// Always is set by the scalar `always`.
	Always    bool                   `yaml:"-"`
	All       []Condition            `yaml:"all"`
	Any       []Condition            `yaml:"any"`
	Not       *Condition             `yaml:"not"`
	List      StringList             `yaml:"list"`
	CIDR      StringList             `yaml:"cidr"`
	Continent StringList             `yaml:"continent"`
	Country   StringList             `yaml:"country"`
	Region    StringList             `yaml:"region"`
	City      StringList             `yaml:"city"`
	ASN       Uint32List             `yaml:"asn"`
	ASNOrg    StringList             `yaml:"asn_org"`
	Header    map[string]HeaderMatch `yaml:"header"`
	Time      *TimeMatch             `yaml:"time"`
}

// HeaderMatch is `present`, `absent` or a map with exactly one of equals, prefix,
// suffix, contains and regex.
type HeaderMatch struct {
	Present  bool       `yaml:"-"`
	Absent   bool       `yaml:"-"`
	Equals   StringList `yaml:"equals"`
	Prefix   StringList `yaml:"prefix"`
	Suffix   StringList `yaml:"suffix"`
	Contains StringList `yaml:"contains"`
	Regex    string     `yaml:"regex"`
}

// TimeMatch matches the time of the decision in a time zone: its weekday and its time
// of day. Weekdays and Hours are checked independently; an unset one matches always.
type TimeMatch struct {
	// Zone is an IANA time zone name (Europe/Berlin); empty means UTC.
	Zone string `yaml:"zone"`
	// Weekdays are days (mon … sun) or ranges of days (mon-fri).
	Weekdays StringList `yaml:"weekdays"`
	// Hours are ranges of the time of day, HH:MM-HH:MM, the end excluded; a range whose
	// end is before its start runs over midnight (22:00-06:00).
	Hours StringList `yaml:"hours"`
}

// Duration is a time.Duration written with a unit (30s, 5m).
type Duration time.Duration

// ByteSize is a size in bytes written with a unit (64MiB).
type ByteSize int64

// StringList is a list of strings that may be written as a single string.
type StringList []string

// Uint32List is a list of numbers that may be written as a single number.
type Uint32List []uint32
