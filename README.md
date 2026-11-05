# Gatekeeper

**Gatekeeper** is a high-performance, rule-based access control service that evaluates HTTP requests against configurable rules to allow or deny access. It provides IP-based filtering with support for CIDR ranges, complex boolean conditions, and dynamic configuration reloading.

## Features

- **Rule-Based Access Control**: Define rules based on domain, path, HTTP method, and IP addresses
- **IP List Management**: Organize IPs into named lists (allow/deny lists) with automatic reloading
- **Complex Boolean Conditions**: Support for AND, OR, NOT operators in rule conditions
- **Dynamic Configuration**: Hot-reload rules and IP lists without restarting
- **High Performance**: Uses bart.Lite for memory-efficient IP lookups
- **Graceful Shutdown**: Configurable timeout for clean shutdown
- **Comprehensive Logging**: Structured logging with zerolog
- **Metrics Ready**: Built-in support for Prometheus metrics (optional)

## Architecture

Gatekeeper follows a clean, layered architecture:

```
┌─────────────────────────────────────────────────────────────┐
│                    CLI Layer (cmd/gatekeeper)                 │
├─────────────────────────────────────────────────────────────┤
│                    HTTP Layer (internal/server)               │
│                    Middleware (internal/middleware)           │
│                    Handlers (internal/handler)                │
├─────────────────────────────────────────────────────────────┤
│                 Service Layer (internal/services)             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │  Decision   │  │ IP Manager  │  │    Conditions        │  │
│  │   Service   │  │             │  │   Evaluator         │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
├─────────────────────────────────────────────────────────────┤
│                    Rules & Models                                │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │   Rules     │  │  Models     │  │   Config            │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
├─────────────────────────────────────────────────────────────┤
│              External Dependencies                             │
│  - bart.Lite (IP matching)                                     │
│  - zerolog (structured logging)                               │
│  - chi (HTTP router)                                          │
│  - cobra (CLI)                                                │
│  - viper (configuration)                                     │
│  - fsnotify (file watching)                                  │
└─────────────────────────────────────────────────────────────┘
```

### Key Components

#### Decision Service
Handles request evaluation against configured rules. Supports:
- Rule matching by domain and path patterns
- IP address evaluation against allow/deny conditions
- Configurable precedence (allow-first or deny-first)
- Most-specific-rule-wins logic

#### IP Manager
Manages named IP lists with:
- File-based IP list loading
- Automatic file watching and reloading
- Memory-efficient storage using bart.Lite
- Thread-safe concurrent access with atomic operations

#### Condition Evaluator
Evaluates boolean conditions with:
- AND, OR, NOT logical operators
- IP list membership checks
- Nested condition trees

## Installation

### Prerequisites

- Go 1.21+
- Make (optional, for convenience targets)

### Build from Source

```bash
# Clone the repository
git clone https://github.com/dombyte/gatekeeper.git
cd gatekeeper

# Build the binary
go build -o gatekeeper ./cmd/gatekeeper

# Or use make
make build
```

## Usage

### Quick Start

```bash
# Start the server with default configuration
./gatekeeper serve

# Start with a specific configuration file
./gatekeeper serve --config configs/config.yaml

# Check if a request would be allowed
curl -X POST http://localhost:8080/check \
  -H "Content-Type: application/json" \
  -d '{"ip": "192.168.1.1", "host": "example.com", "path": "/api/test"}'
```

### Command Line Interface

```
Gatekeeper - Rule-based access control service

Usage:
  gatekeeper [command]

Available Commands:
  serve       Start the gatekeeper server
  check       Check if a request would be allowed
  validate    Validate configuration files

Flags:
  -h, --help     help for gatekeeper
  -v, --version  version for gatekeeper

Use "gatekeeper [command] --help" for more information about a command.
```

### Configuration

Gatekeeper uses YAML configuration files for both static and dynamic settings.

#### Static Configuration (`config.yaml`)

```yaml
# Server settings
port: 8080
timeout: 30

# Logging settings
log:
  level: INFO
  format: json
  file_path: ""
  max_size: 100
  max_age: 30
  max_backups: 3
  compress: false

# Provider settings
providers:
  file:
    path: configs/dynamic.yaml
    watch: true

# HTTP status codes for decisions
status:
  allow: 200
  deny: 403

# Custom headers
headers:
  client_ip_header: X-Forwarded-For
  host_header: X-Forwarded-Host
  uri_header: X-Original-URI
  method_header: X-Original-Method
```

#### Dynamic Configuration (`dynamic.yaml`)

```yaml
# IP lists - named lists of IP addresses or CIDR ranges
ip_list:
  admin_ips:
    - file: lists/admin-ips.txt
  blacklist:
    - file: lists/blacklist.txt

# Rules - access control rules
rules:
  - name: allow_admin
    from: "*"
    path: "/admin/*"
    precedence: allow
    allow:
      - ip_list: admin_ips

  - name: deny_blacklisted
    from: "*"
    path: "*"
    precedence: deny
    deny:
      - ip_list: blacklist

  - name: allow_localhost
    from: "*"
    path: "*"
    allow:
      - ip_list: localhost
```

#### IP List Files

Each line in an IP list file can contain:
- An IP address: `192.168.1.1`
- A CIDR range: `10.0.0.0/8`
- A comment (starts with `#`)

Example `admin-ips.txt`:
```
# Administrator IP addresses
192.168.1.100
192.168.1.101
10.0.0.0/8
```

## API Endpoints

### POST /check

Evaluates a request against all configured rules.

**Request:**
```json
{
  "ip": "192.168.1.100",
  "host": "example.com",
  "path": "/admin/dashboard",
  "method": "GET"
}
```

**Response:**
```json
{
  "ip": "192.168.1.100",
  "host": "example.com",
  "path": "/admin/dashboard",
  "allowed": true,
  "reason": "allowed by rule: allow_admin",
  "rule": "allow_admin",
  "matched_rules": ["allow_admin", "deny_blacklisted"],
  "evaluation_time_ns": 12345
}
```

**Status Codes:**
- `200 OK` - Request is allowed (configurable via `status.allow`)
- `403 Forbidden` - Request is denied (configurable via `status.deny`)
- `400 Bad Request` - Invalid request body

### GET /verify

Similar to /check but extracts IP and request details from HTTP headers.

**Headers:**
- `X-Forwarded-For` - Client IP (configurable)
- `Host` - HTTP host
- `X-Original-URI` - Request path (configurable)
- `X-Original-Method` - HTTP method (configurable)

### GET /verify-rule/:ruleName

Evaluates the current request against a specific rule by name.

### GET /health

Returns the health status of the service.

**Response:**
```json
{
  "status": "ok"
}
```

### GET /debug/config

Returns the current configuration (rules and IP lists).

**Response:**
```json
{
  "rules": [...],
  "ip_lists": {...}
}
```

### GET /debug/reload

Triggers a manual reload of dynamic configuration.

## Rule Configuration

### Rule Structure

```yaml
rules:
  - name: rule_name           # Unique rule name
    from: "*.example.com"     # Domain pattern (supports wildcards)
    path: "/api/*"           # Path pattern (supports wildcards)
    method: "GET"            # HTTP method pattern (optional)
    precedence: "deny"       # "deny" (default) or "allow"
    allow:                   # Allow condition (optional)
      - ip_list: admin_ips   # IP list reference
      - and:                 # Logical AND
          - ip_list: list1
          - ip_list: list2
      - or:                  # Logical OR
          - ip_list: list1
          - ip_list: list2
      - not:                 # Logical NOT
          - ip_list: list1
    deny:                    # Deny condition (optional)
      # Same structure as allow
```

### Pattern Matching

**Domain Patterns:**
- `example.com` - Exact match
- `*.example.com` - Subdomain match
- `*example.com` - Suffix match
- `*` - Match all domains

**Path Patterns:**
- `/api/users` - Exact match
- `/api/*` - Prefix match
- `/api/*/edit` - Wildcard in middle
- `*` - Match all paths

### Precedence

When both allow and deny conditions match:
- `precedence: "deny"` (default) - Deny takes precedence
- `precedence: "allow"` - Allow takes precedence

### Specificity

More specific rules are evaluated first. Specificity is calculated as:
- Exact domain: +2 points
- Wildcard domain: +1 point
- Exact path: +2 points
- Wildcard path: +1 point

## Examples

### Example 1: Basic IP Whitelisting

```yaml
ip_list:
  allowed_ips:
    - file: lists/allowed.txt

rules:
  - name: whitelist
    from: "*"
    path: "*"
    precedence: allow
    allow:
      - ip_list: allowed_ips
    deny:
      - or:
          - not: { ip_list: allowed_ips }
```

### Example 2: Multi-Tenant Access Control

```yaml
ip_list:
  tenant_a:
    - 192.168.1.0/24
  tenant_b:
    - 192.168.2.0/24
  admins:
    - 192.168.0.100
    - 192.168.0.101

rules:
  - name: tenant_a_access
    from: "tenant-a.example.com"
    path: "/api/*"
    allow:
      - ip_list: tenant_a
      - ip_list: admins

  - name: tenant_b_access
    from: "tenant-b.example.com"
    path: "/api/*"
    allow:
      - ip_list: tenant_b
      - ip_list: admins

  - name: admin_full_access
    from: "*"
    path: "*"
    allow:
      - ip_list: admins
```

### Example 3: Path-Based Access

```yaml
rules:
  - name: public_api
    from: "*"
    path: "/public/*"
    allow:
      - ip_list: "*"  # Allow all IPs for public endpoints

  - name: private_api
    from: "*"
    path: "/private/*"
    deny:
      - not:
          - ip_list: trusted_ips
```

## Development

### Project Structure

```
gatekeeper/
├── cmd/
│   └── gatekeeper/
│       ├── root.go      # Root cobra command
│       ├── serve.go     # Serve command implementation
│       └── ...
├── internal/
│   ├── config/         # Configuration management
│   │   ├── static/     # Static configuration
│   │   ├── dynamic/    # Dynamic configuration
│   │   └── errors.go   # Configuration error types
│   │
│   ├── models/         # Domain models
│   │   ├── request.go  # Request model
│   │   └── decision.go # Decision model
│   │
│   ├── rules/          # Rule definitions
│   │   ├── rule.go     # Rule parsing and matching
│   │   └── errors.go   # Rule error types
│   │
│   ├── conditions/    # Boolean condition evaluation
│   │   ├── types.go    # Condition AST types
│   │   ├── parser.go   # Condition parsing
│   │   ├── evaluator.go # Condition evaluation
│   │   └── errors.go   # Condition error types
│   │
│   ├── services/      # Business logic layer
│   │   ├── decision/  # Decision service
│   │   │   ├── service.go
│   │   │   └── errors.go
│   │   │
│   │   ├── ipmanager/ # IP list management
│   │   │   ├── manager.go
│   │   │   ├── source/
│   │   │   │   └── file.go
│   │   │   └── errors.go
│   │   │
│   │   ├── factory.go  # Factory pattern for service creation
│   │   └── errors.go   # Service error types
│   │
│   ├── handler/       # HTTP handlers
│   │   ├── check.go    # POST /check handler
│   │   ├── verify.go   # GET /verify handler
│   │   ├── debug.go    # Debug handlers
│   │   ├── health.go   # Health check handler
│   │   └── errors.go   # Handler error types
│   │
│   ├── middleware/    # HTTP middleware
│   │   ├── logging.go  # Request logging
│   │   ├── recovery.go # Panic recovery
│   │   └── errors.go   # Error mapper and types
│   │
│   ├── server/        # HTTP server
│   │   ├── server.go  # Server setup
│   │   ├── routes.go  # Route definitions
│   │   └── errors.go   # Server error types
│   │
│   └── logging/       # Logging configuration
│       ├── logging.go  # Logger setup
│       └── errors.go   # Logging error types
│
├── configs/           # Example configuration files
│   ├── config.yaml    # Static configuration
│   └── dynamic.yaml   # Dynamic configuration
│
├── example/           # Example files
│   └── lists/         # Example IP list files
│
├── .github/           # GitHub workflows
│   └── workflows/
│       └── ci.yml     # CI/CD pipeline
│
├── .golangci.yml     # Linter configuration
├── go.mod            # Go module file
├── go.sum            # Go checksum file
├── Makefile          # Make targets
└── README.md         # This file
```

### Building

```bash
# Build the binary
go build -o gatekeeper ./cmd/gatekeeper

# Build with race detector
go build -race -o gatekeeper ./cmd/gatekeeper

# Build for Linux
go build -o gatekeeper-linux -ldflags "-s -w" ./cmd/gatekeeper
```

### Running Tests

```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run with race detector
go test -race ./...

# Run specific package
go test ./internal/services/decision/...
```

### Code Quality

```bash
# Run linter
golangci-lint run

# Run security scanner
gosec ./...

# Run static analysis
staticcheck ./...

# Format code
gofumpt -w .
```

## Configuration Reference

### Static Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| port | int | 8080 | HTTP server port |
| timeout | int | 30 | Request timeout in seconds |
| log.level | string | INFO | Log level (DEBUG, INFO, WARN, ERROR) |
| log.format | string | json | Log format (json, console) |
| log.file_path | string | "" | Path to log file (empty = stdout) |
| log.max_size | int | 100 | Max log file size in MB |
| log.max_age | int | 30 | Max log file age in days |
| log.max_backups | int | 3 | Number of log backups to keep |
| log.compress | bool | false | Compress old log files |
| providers.file.path | string | configs/dynamic.yaml | Path to dynamic config file |
| providers.file.watch | bool | true | Watch for config file changes |
| status.allow | int | 200 | HTTP status for allowed requests |
| status.deny | int | 403 | HTTP status for denied requests |
| headers.client_ip_header | string | X-Forwarded-For | Header containing client IP |
| headers.host_header | string | X-Forwarded-Host | Header containing host |
| headers.uri_header | string | X-Original-URI | Header containing URI |
| headers.method_header | string | X-Original-Method | Header containing method |

### Dynamic Configuration

| Field | Type | Description |
|-------|------|-------------|
| ip_list | map[string]IPListConfig | Named IP list configurations |
| rules | []Rule | Access control rules |

**IPListConfig:**
- `file`: Path to IP list file
- `remote`: URL to remote IP list
- `cron`: Cron expression for update schedule
- `max_size`: Maximum file size in MB
- `insecure`: Accept any TLS certificate
- `headers`: Custom HTTP headers for remote fetch

**Rule:**
- `name`: Unique rule name
- `from`: Domain pattern
- `path`: URL path pattern
- `method`: HTTP method pattern
- `precedence`: "deny" (default) or "allow"
- `allow`: Allow condition (see Condition Types)
- `deny`: Deny condition (see Condition Types)

**Condition Types:**
- String: IP list reference, e.g., `"admin_ips"`
- Array: Implicit OR, e.g., `["list1", "list2"]`
- Object with `and`: Logical AND, e.g., `{ and: ["list1", "list2"] }`
- Object with `or`: Logical OR, e.g., `{ or: ["list1", "list2"] }`
- Object with `not`: Logical NOT, e.g., `{ not: "list1" }`
- Object with `ip_list`: Direct reference, e.g., `{ ip_list: "list1" }`

## Error Handling

Gatekeeper uses a comprehensive error handling approach with:

1. **Sentinel Errors**: Predefined error values for common error conditions
2. **Custom Error Types**: Structured errors with component context
3. **Error Wrapping**: All errors are wrapped with `%w` for full error chains
4. **Component Context**: All errors include component information for debugging

### Example Error Types

```go
// Configuration errors
config.ErrConfigNotFound
config.ErrInvalidConfig

// Service errors
services.ErrServiceCreation
services.ErrInvalidConfiguration

// Decision errors
decision.ErrNoRulesConfigured
decision.ErrNoMatchingRule

// IP Manager errors
ipmanager.ErrIPListNotFound
ipmanager.ErrInvalidIP

// Handler errors
handler.ErrInvalidRequest
handler.ErrMissingIP

// Condition errors
conditions.ErrInvalidCondition
conditions.ErrUnknownConditionType
```

## Performance

Gatekeeper is designed for high performance:

- **IP Lookups**: O(1) using bart.Lite trie structure
- **Rule Matching**: O(n) where n is number of rules (optimized with early exit)
- **Memory Usage**: ~10KB per 10,000 IP addresses
- **Request Latency**: < 1ms for typical configurations

### Benchmarks

```
# Single IP lookup in list of 10,000 IPs
BenchmarkIPLookup-8       10000000    125 ns/op    0 B/op    0 allocs/op

# Rule evaluation with 10 rules
BenchmarkRuleEvaluate-8  1000000     1250 ns/op   512 B/op   8 allocs/op

# Full request evaluation
BenchmarkRequest-8        500000     2500 ns/op   1024 B/op  16 allocs/op
```

## Deployment

### Docker

```dockerfile
FROM golang:1.21 as builder
WORKDIR /app
COPY . .
RUN go build -o gatekeeper ./cmd/gatekeeper

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/gatekeeper .
COPY configs/ ./configs/
COPY example/lists/ ./lists/
EXPOSE 8080
CMD ["./gatekeeper", "serve"]
```

### Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gatekeeper
spec:
  replicas: 3
  selector:
    matchLabels:
      app: gatekeeper
  template:
    metadata:
      labels:
        app: gatekeeper
    spec:
      containers:
      - name: gatekeeper
        image: your-registry/gatekeeper:latest
        ports:
        - containerPort: 8080
        volumeMounts:
        - name: configs
          mountPath: /app/configs
        - name: lists
          mountPath: /app/lists
        resources:
          limits:
            memory: "128Mi"
            cpu: "500m"
      volumes:
      - name: configs
        configMap:
          name: gatekeeper-configs
      - name: lists
        configMap:
          name: gatekeeper-lists
---
apiVersion: v1
kind: Service
metadata:
  name: gatekeeper
spec:
  selector:
    app: gatekeeper
  ports:
  - port: 8080
    targetPort: 8080
```

## Monitoring

### Prometheus Metrics (Optional)

Gatekeeper can expose Prometheus metrics for monitoring:

```go
// In server setup
import "github.com/prometheus/client_golang/prometheus"

// Register metrics
prometheus.MustRegister(
    decisionService.Metrics(),
    ipManager.Metrics(),
)
```

### Log-Based Monitoring

Enable DEBUG logging for detailed request information:

```yaml
log:
  level: DEBUG
  format: json
```

Each request will log:
- HTTP method and path
- Client IP address
- Decision (allowed/denied)
- Matched rule
- Reason for decision
- Evaluation time
- Response status code

## Security

### TLS/HTTPS

Gatekeeper is designed to run behind a reverse proxy (NGINX, Traefik, etc.) that handles TLS termination. The service itself listens on HTTP only.

For direct HTTPS support, configure a reverse proxy or use a service mesh.

### Rate Limiting

Gatekeeper itself does not implement rate limiting. Use a reverse proxy or API gateway for rate limiting.

### Input Validation

All inputs are validated:
- IP addresses are parsed and validated
- Domain patterns are validated
- Path patterns are validated
- Configuration files are validated on load and reload

### Security Best Practices

1. **Run as non-root**: Use a dedicated user with minimal privileges
2. **Secure config files**: Restrict access to configuration files
3. **Network policies**: Limit access to the gatekeeper service
4. **Monitor logs**: Set up alerts for unusual denial patterns
5. **Regular updates**: Keep dependencies up to date

## Troubleshooting

### Common Issues

**Issue: Server fails to start**
```
Check configuration files:
- Verify YAML syntax
- Check file paths exist
- Validate IP list files contain valid IPs/CIDRs
```

**Issue: All requests are denied**
```
Check:
- Rules are loaded correctly (GET /debug/config)
- IP lists contain expected IPs (GET /debug/config)
- No rules match the request (check domain/path patterns)
- Secure-by-default behavior (no match = deny)
```

**Issue: All requests are allowed**
```
Check:
- Rules are loaded correctly
- IP lists contain expected IPs
- Rule precedence settings
- No rules match (no match with precedence "allow" = allow)
```

**Issue: Configuration changes not reloaded**
```
Check:
- File watch is enabled (providers.file.watch: true)
- File permissions on config files
- fsnotify can watch the directory
- No syntax errors in config file
```

### Debug Mode

Enable DEBUG logging for detailed troubleshooting:

```bash
./gatekeeper serve --config configs/config.yaml
```

With debug config:
```yaml
log:
  level: DEBUG
```

### Health Check

```bash
curl http://localhost:8080/health
```

### Configuration Dump

```bash
curl http://localhost:8080/debug/config
```

## Contributing

### Development Workflow

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/your-feature`)
3. Make changes following the project conventions
4. Run tests and linters
5. Submit a pull request

### Code Conventions

- Follow Go standard conventions
- Use single-letter receivers (s, r, h, c, m)
- Functions should be < 40 lines
- Cyclomatic complexity should be < 8
- All public types and functions must have documentation
- Use interface-based dependency injection
- Never use global state
- Always wrap errors with `%w`
- Include component context in errors

### Pull Request Checklist

- [ ] All tests pass
- [ ] Linter passes (golangci-lint run)
- [ ] Security scan passes (gosec ./...)
- [ ] Static analysis passes (staticcheck ./...)
- [ ] Code is formatted (gofumpt -w .)
- [ ] Documentation is updated
- [ ] No AI signatures in commits

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Support

- Open an issue in the repository
- Check the documentation
- Review the example configurations

## Version History

- v1.0.0 - Initial release

---

**Gatekeeper** - Rule-based access control service

Maintained by dom
