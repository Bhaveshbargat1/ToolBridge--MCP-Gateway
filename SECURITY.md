# ToolBridge Enterprise MCP Gateway Security Policy

## Security Model & Gateway Philosophy

ToolBridge is an enterprise Model Context Protocol (MCP) Gateway acting as a secure boundary between Large Language Models (LLMs), AI coding clients (such as TermiCode AI), and sensitive backend upstream systems (filesystem, databases, GitHub).

Our security model enforces **Defense-in-Depth Across Protocol Boundaries**:
- **Authentication & RBAC:** No unauthenticated access is permitted. Three distinct role tiers (`admin`, `operator`, `readonly`) enforce least privilege.
- **Upstream Tool Sandboxing:** Every upstream MCP server enforces its own strict containment barrier.
- **SQL Guard & AST Inspection:** Database queries are analyzed at the AST token level to prevent data modification or exfiltration.
- **Network Boundaries:** Native TLS termination, strict CORS origin controls, and sliding-window rate limiting defend the HTTP and SSE APIs.

---

## Security Features & Mitigations

### 1. Role-Based Access Control (RBAC) & Key Management
- Configured via environment variables (`TOOLBRIDGE_ADMIN_KEY`, `TOOLBRIDGE_OPERATOR_KEY`, `TOOLBRIDGE_READONLY_KEY`).
- Insecure default keys (`admin123`, `test`, `default`) trigger fast-fail startup warnings.
- API keys are verified using constant-time string comparisons to prevent timing attacks.
- Header authentication supports both `X-API-Key` and `Authorization: Bearer <key>`.

### 2. Upstream Filesystem Sandbox Guard
- Upstream filesystem servers enforce confinement to `workspace_sandbox/` (or configured `FILESYSTEM_SANDBOX_ROOT`).
- Directory traversal (`../../`) is rejected with immediate `SecurityViolationError`.
- Credential paths (`.env`, `.git`, SSH keys, private certificates) are shielded from listing or reading.

### 3. PostgreSQL SQL Guard & AST Verification
- Read-only database operations parse queries with `sqlparse` into syntax trees.
- Prohibited statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, `GRANT`) are blocked deterministically.
- Semicolons and stacked query execution are forbidden to prevent statement piggybacking.

### 4. Network Hardening (TLS & CORS)
- Native TLS termination can be configured via `TOOLBRIDGE_SSL_KEYFILE` and `TOOLBRIDGE_SSL_CERTFILE`.
- CORS middleware strictly restricts allowed origins via `TOOLBRIDGE_CORS_ORIGINS` (defaults to local loopback addresses).
- Request logging middleware strips sensitive headers (`Authorization`, `X-API-Key`) to prevent credential leakage into server logs.

### 5. Sliding-Window Rate Limiting
- In-memory rate limiting throttles requests per client IP / token to protect upstream systems from brute-force attempts and denial-of-service spikes.

### 6. Audit Trail Logging
- Every tool invocation records an immutable audit entry in SQLite (`AuditLog`) containing caller identity, tool name, input arguments, execution duration, and outcome status.

---

## Vulnerability Reporting

If you identify a security issue in ToolBridge:
1. Please do not submit public GitHub issues.
2. Email `security@toolbridge.enterprise` with technical reproduction steps and severity analysis.
3. Vulnerabilities will be triaged and addressed with priority security releases.
