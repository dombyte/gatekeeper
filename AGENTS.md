# Gatekeeper Development Guidelines

## Principles

### 1. Single Responsibility Principle
- Each package has ONE clear purpose
- Each file has ONE clear responsibility
- Each function does ONE thing well

### 2. Dependency Direction
Dependencies MUST flow downward in this order:
```
routes -> handlers -> services -> models
```
- HTTP layer (routes, handlers, middleware) depends on service layer
- Service layer depends on models
- Models contain NO business logic (pure data structures)
- NEVER reverse these dependencies

### 3. No Circular Dependencies
- Absolutely NO circular imports between packages
- Use interfaces for decoupling when needed
- If you see a circular dependency, refactor immediately

### 4. Clear API Boundaries
- Each package exposes a MINIMAL public API
- Internal details stay unexported (lowercase)
- Public API should be stable and well-documented
- Prefer small, focused interfaces over large ones

### 5. Avoid Global State
- NO global variables for configuration or dependencies
- Use dependency injection instead
- Configuration is passed explicitly to components
- State is managed through struct fields, not globals

### 6. Testable Components
- Design packages to be testable in isolation
- Use interfaces for external dependencies (HTTP clients, file system, etc.)
- Business logic belongs in service layer where it can be unit tested
- Handlers should be thin and delegate to services

## Project Structure

```
gatekeeper/
├── go.mod
├── go.sum
├── main.go                    # Entry point using cobra
├── AGENTS.md                 # This file - development guidelines
│
├── cmd/
│   └── gatekeeper/
│       ├── root.go           # Root cobra command
│       ├── serve.go          # Serve command
│       ├── check.go          # Check command
│       └── validate.go       # Validate command
│
├── internal/
│   ├── config/              # Configuration management
│   │   ├── static/           # Static configuration
│   │   │   ├── config.go     # Static config loading and validation
│   │   │   └── models.go     # Static config structs
│   │   │
│   │   ├── dynamic/          # Dynamic configuration
│   │   │   ├── config.go     # Dynamic config loading and validation
│   │   │   ├── models.go     # Dynamic config structs
│   │   │   └── watcher.go     # File watching and auto-reload
│   │   │
│   │   └── loader.go         # Shared config file loading with viper
│   │
│   ├── models/               # Domain models (no business logic)
│   │   ├── decision.go       # Decision struct (Allowed, Reason, etc.)
│   │   └── request.go        # Request model
│   │
│   ├── services/             # Business logic layer
│   │   ├── decision/         # Decision service (rule evaluation)
│   │   │   ├── service.go    # Main DecisionService with interfaces
│   │   │   ├── evaluator.go   # Rule and condition evaluation
│   │   │   └── matcher.go     # Rule matching by specificity
│   │   │
│   │   └── ipmanager/        # IP list management
│   │       ├── service.go    # IPManager service interface
│   │       ├── manager.go    # IP List Manager with bart.Lite
│   │       └── source/       # IP list sources
│   │           ├── file.go    # File-based IP list loading
│   │           └── remote.go  # Remote HTTP IP list loading
│   │
│   ├── ipmatcher/            # IP matching with bart.Lite (low-level)
│   │   └── matcher.go        # bart.Lite wrapper for IP lookups
│   │
│   ├── rules/               # Rule definitions
│   │   ├── rule.go           # Rule struct and parsing from YAML
│   │   └── rule_test.go      # Rule parsing tests
│   │
│   ├── conditions/          # Boolean condition evaluation
│   │   ├── evaluator.go      # Condition tree evaluator
│   │   ├── parser.go         # Parse YAML conditions into AST
│   │   ├── types.go          # Condition AST node types
│   │   └── condition_test.go # Condition evaluation tests
│   │
│   ├── handler/             # HTTP handlers (call services, no business logic)
│   │   ├── check.go          # IP check handler
│   │   ├── verify.go         # Request verification handler
│   │   ├── debug.go          # Debug handler
│   │   └── health.go         # Health check handler
│   │
│   ├── middleware/          # HTTP middleware
│   │   ├── logging.go        # Request logging
│   │   ├── metrics.go        # Prometheus metrics (optional)
│   │   └── recovery.go       # Panic recovery
│   │
│   ├── server/              # HTTP server
│   │   ├── server.go         # Server setup with chi
│   │   └── routes.go         # Route definitions
│   │
│   └── logging/             # Logging with zerolog
│       └── logging.go        # Logger setup and helpers
│
├── configs/                 # Example configuration files
│   ├── config.yaml          # Static config example
│   └── dynamic.yaml         # Dynamic config example
│
├── example/
│   ├── lists/               # Example IP list files
│   │   ├── admin-ips.txt
│   │   └── blacklist.txt
│   └── ipgate.yaml          # Combined example config
│
└── test/                   # Integration tests
    └── integration_test.go
```

## Package Responsibilities

### cmd/ - CLI Entry Points
- Contains cobra command definitions
- Parses CLI flags and environment variables
- Creates and wires up dependencies
- Starts the application
- NO business logic

### internal/config/ - Configuration
- Static config: loaded once at startup, immutable
- Dynamic config: loaded from file, watchable, reloadable
- Validation of all configuration
- Uses viper for config management

### internal/models/ - Domain Models
- Pure data structures (structs)
- NO business logic
- NO dependencies on other internal packages
- Can be used by any layer

### internal/services/ - Business Logic
- Contains all business logic
- Decision making (allow/deny)
- IP list management
- Rule evaluation
- Interfaces for decoupling
- Coordinates between models and external dependencies

### internal/services/decision/ - Decision Service
- Evaluate requests against rules
- Apply precedence logic (deny/allow)
- Handle boolean operators (AND, OR, NOT)
- Return decisions with reasons

### internal/services/ipmanager/ - IP List Management
- Manage named IP lists using bart.Lite
- Load from file and remote sources
- Merge multiple sources per list
- Thread-safe operations with RWMutex
- Auto-reload and watch capabilities

### internal/ipmatcher/ - IP Matching
- Low-level IP matching using bart.Lite
- Pure IP lookup operations
- No rule evaluation logic

### internal/rules/ - Rule Definitions
- Rule struct definitions
- Rule parsing from YAML
- Rule matching (domain, path patterns)
- Specificity calculation
- No evaluation logic (that's in services)

### internal/conditions/ - Condition Evaluation
- Boolean condition parsing and evaluation
- AND, OR, NOT operator support
- Condition tree AST
- Pure functions, no side effects

### internal/handler/ - HTTP Handlers
- Handle HTTP requests
- Extract request data
- Call service layer
- Format responses
- NO business logic
- Thin layer between routes and services

### internal/middleware/ - HTTP Middleware
- Request logging
- Error recovery
- Metrics collection
- Cross-cutting concerns

### internal/server/ - HTTP Server
- Chi router setup
- Route definitions
- Server lifecycle management
- Middleware registration

### internal/logging/ - Logging
- Zerolog setup and configuration
- Logger helpers
- Structured logging utilities

## What NOT to Do

### Architecture Violations
- Don't mix middleware and handlers in the same package
- Don't put business logic in handler packages (belongs in service layer)
- Don't put business logic in models (models are pure data)
- Don't create utility functions in domain packages (belongs in utils or specific package)
- Don't duplicate data structures across packages

### Code Quality Violations
- Don't use global variables for configuration or dependencies
- Don't panic - return errors explicitly
- Don't ignore errors - always handle or return them
- Don't use `init()` functions for side effects

### Testing Violations
- Don't test implementation details, test behavior
- Don't skip tests for "simple" functions
- Don't write tests that depend on external services without mocking

### Performance Violations
- Don't iterate over bart tables - use Size() for counts
- Don't hold locks during I/O operations
- Don't load large files without size limits
- Don't block the main goroutine

### Security Violations
- Don't trust user input without validation
- Don't log sensitive information (IPs in debug mode only with explicit config)
- Don't expose debug endpoints in production
- Don't use insecure TLS configurations

## File Organization

### File Naming
- `types.go` - Type definitions for the package
- `service.go` - Main service implementation
- `interface.go` - Interface definitions (if not in types.go)
- `<name>.go` - Specific functionality
- `<name>_test.go` - Tests for that functionality

### File Structure
- Keep files small and focused
- One logical component per file
- Test files mirror the structure of their source files
- Use `_test.go` suffix for test files

## Error Handling

- Always return errors explicitly
- Use typed errors where appropriate
- Wrap errors with context
- Never panic in library code
- Panic only in unrecoverable situations (not for business logic)

## Logging

- Use zerolog for all logging
- Use structured logging with fields
- Log at appropriate levels (DEBUG, INFO, WARN, ERROR, FATAL)
- Include context in log fields (request ID, IP, rule, etc.)
- Don't log sensitive data in production

## Performance Considerations

- Use bart.Lite for IP lists (memory optimized)
- Prefer sync.RWMutex for read-heavy concurrent access
- Cache compiled rules and conditions
- Use atomic operations for counters
- Watch for goroutine leaks
- Use Size() method for counting ACL entries (not All())

## Testing

- Unit tests for all packages
- Integration tests for critical paths
- Test edge cases (empty lists, nil values, etc.)
- Use table-driven tests for similar cases
- Mock external dependencies
