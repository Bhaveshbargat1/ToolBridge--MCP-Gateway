# ToolBridge: Enterprise Model Context Protocol (MCP) Gateway

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/release/python-3120/)
[![MCP SDK v2](https://img.shields.io/badge/mcp--sdk-v2.3.0-green.svg)](https://modelcontextprotocol.io/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115.0-009688.svg)](https://fastapi.tiangolo.com/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.40.0-FF4B4B.svg)](https://streamlit.io/)
[![Tests](https://img.shields.io/badge/tests-286%20passed-brightgreen.svg)]()
[![Security](https://img.shields.io/badge/Security-Zero%20Trust%20Gateway-red.svg)]()

> **ToolBridge** is a high-performance, enterprise-grade **Model Context Protocol (MCP) Gateway** that multiplexes multiple upstream MCP servers into a single, secure, namespaced endpoint for downstream AI applications (Claude Desktop, Cursor, IDEs, and autonomous LLM agents like TermiCode AI). It enforces pre-flight JSON schema validation, Role-Based Access Control (RBAC), transport-level SSRF / DNS rebinding defense, Fernet secret encryption at rest, rate limiting, and immutable audit logging.

## 🌐 Live Cloud Demo

- **Gateway Control Center:** https://toolbridge-mcp-gateway.onrender.com/
- **Interactive API Docs (Swagger):** https://toolbridge-mcp-gateway.onrender.com/docs
- **Readiness Probe:** https://toolbridge-mcp-gateway.onrender.com/health/ready
- **Public Read-Only Demo Key:** `tb_3aNNQ-GvT5yzfoimuxRUJqu4ot5L7vKJ0TTO_1DtB0g`
  - Click **Keys Set** in the top-right and paste this key into **Readonly Key** (and select **Role: Readonly**) to load all **13 MCP tools** (`filesystem`, `postgres`, `github`), run **DB Query** / **List Files**, and test **SQLi Block**, **Traversal Block**, and **RBAC 403** enforcement.

---

## 📑 Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Key Features](#2-key-features)
3. [Supported Upstream Servers](#3-supported-upstream-servers)
4. [Supported Transports](#4-supported-transports)
5. [Security Architecture & Defense-in-Depth](#5-security-architecture--defense-in-depth)
6. [Quickstart Guide](#6-quickstart-guide)
7. [TermiCode AI Integration & One-Click Pairing](#7-termicode-ai-integration--one-click-pairing)
8. [Configuration Reference](#8-configuration-reference)
9. [REST API Reference](#9-rest-api-reference)
10. [Streamlit Observability Dashboard](#10-streamlit-observability-dashboard)
11. [Automated Testing & Quality Verification](#11-automated-testing--quality-verification)
12. [Troubleshooting Guide](#12-troubleshooting-guide)
13. [Honest Production Readiness & Known Limitations](#13-honest-production-readiness--known-limitations)
14. [Portfolio Demonstration Guide](#14-portfolio-demonstration-guide)
15. [License & Contributing](#15-license--contributing)

---

## 1. Architecture Overview

ToolBridge decouples downstream AI clients from direct upstream execution. It acts as both an **MCP Server** to downstream clients and an **MCP Client / Gateway** to upstream servers, separating operations into a dedicated **Control Plane** and high-throughput **Data Plane**:

```mermaid
flowchart TD
    subgraph DownstreamClients ["Downstream AI Clients & Agents"]
        Claude["Claude Desktop (stdio)"]
        Cursor["Cursor IDE (stdio)"]
        TermiCode["TermiCode AI Agent (REST / HTTP)"]
        CustomAgent["Autonomous LLM Workflows"]
    end

    subgraph ToolBridgeGateway ["ToolBridge Enterprise MCP Gateway"]
        subgraph ControlPlane ["Control Plane (Management & Observability)"]
            FastAPIMgmt["FastAPI Management API<br/>(Port 8000)"]
            StreamlitDash["Streamlit Dashboard<br/>(Port 8501)"]
            HealthProbes["Health Probes<br/>(/health/live & /health/ready)"]
            ConfigDB[("Persistent SQLite Config<br/>(upstream_servers)<br/>🔐 Fernet Encrypted")]
        end

        subgraph DataPlane ["Data Plane (Zero-Trust Security & Multiplexing)"]
            DownstreamStdio["Downstream Gateway Server<br/>(mcp.server.lowlevel.Server)"]
            AuthRBAC["Authentication & RBAC Gate<br/>(Admin / Operator / Readonly)"]
            RateLimit["Sliding Window Rate Limiter<br/>(In-Memory O(1) Deque)"]
            PreflightValidate["JSON Schema Pre-flight Validator"]
            SecGuards["Security Guards<br/>(Path Traversal & SQL AST)"]
            ToolRouter["Dynamic Tool Router & Namespacing<br/>(&lt;server&gt;__&lt;tool&gt;)"]
            AuditStore[("SQLite Audit Log<br/>(audit_logs)<br/>***REDACTED*** Scrubbing")]
            ClientManager["MCP Client Manager<br/>(Lifecycle & Health Probes)"]
            SSRFNet["SSRF & DNS Rebinding Guard<br/>(IP-dialing & Peer Verification)"]
        end
    end

    subgraph UpstreamServers ["Governed Upstream MCP Servers"]
        FSUpstream["Filesystem Server<br/>(stdio / Sandbox Root)"]
        PGUpstream["PostgreSQL Server<br/>(stdio / AST Read-Only Pool)"]
        GHUpstream["GitHub Server<br/>(stdio / REST Proxy)"]
        HTTPUpstream["Remote MCP Server<br/>(Streamable HTTP / HTTPS)"]
    end

    Claude -->|JSON-RPC 2.0 / stdio| DownstreamStdio
    Cursor -->|JSON-RPC 2.0 / stdio| DownstreamStdio
    TermiCode -->|POST /api/v1/tools/invoke| FastAPIMgmt
    CustomAgent -->|POST /api/v1/tools/invoke| FastAPIMgmt

    FastAPIMgmt --> AuthRBAC
    DownstreamStdio --> AuthRBAC
    StreamlitDash -->|HTTP REST| FastAPIMgmt

    AuthRBAC --> RateLimit
    RateLimit --> PreflightValidate
    PreflightValidate --> SecGuards
    SecGuards --> ToolRouter
    ToolRouter --> AuditStore
    ToolRouter --> ClientManager

    ClientManager -->|stdio subprocess| FSUpstream
    ClientManager -->|stdio subprocess| PGUpstream
    ClientManager -->|stdio subprocess| GHUpstream
    ClientManager --> SSRFNet
    SSRFNet -->|HTTPS (Streamable HTTP)| HTTPUpstream

    FastAPIMgmt --> ConfigDB
    ClientManager -.->|Restore on Boot| ConfigDB
```

---

## 2. Key Features

- **Centralized Tool Multiplexing & Namespacing:** Aggregates disparate upstream tools into a uniform, non-colliding namespace: `<server_id>__<tool_name>` (e.g. `filesystem__read_file`, `postgres__execute_query`).
- **Persistent Server Configuration (Phase 5A):** SQLModel-backed SQLite database persistence (`upstream_servers`). Configurations survive restarts, with automatic background reconnection and Fernet secret encryption at rest.
- **Streamable HTTP MCP Transport (Phase 5B):** First-class support for remote MCP servers over Streamable HTTP (`mcp.client.streamable_http`), sharing the identical governance pipeline as local stdio servers.
- **Connection-Level SSRF & TOCTOU DNS Rebinding Defense (Phase 5B.1):** Custom network transport dials TCP sockets directly to validated IP literals and performs post-connect socket address validation, preventing DNS rebinding race conditions while preserving TLS certificate validation and SNI.
- **Role-Based Access Control (RBAC):** Three distinct authorization roles (`Admin`, `Operator`, `Readonly`) with constant-time key validation. Read-only identities are blocked from destructive tool calls with HTTP 403.
- **Pre-flight JSON Schema Validation:** Incoming tool arguments are verified against the upstream tool's published JSON schema before dispatch, protecting upstreams from malformed payloads.
- **Dual Liveness & Readiness Probes (Phase 3):** Kubernetes-compatible `/health/live` (process alive) and `/health/ready` (database, client manager, and upstream connections healthy).
- **Dashboard Governance & Decoupling (Phase 1):** The Streamlit observability dashboard executes all tools strictly through the authenticated FastAPI gateway, never bypassing security controls.
- **One-Click TermiCode AI Pairing (Phase 4):** Automated CLI (`python -m toolbridge.pair --target termicode`) seamlessly injects credentials and configures TermiCode AI for remote tool invocation.
- **Embedded Operational Copilot:** Built-in AI assistant interface for operational queries, access profile simulations, and human-approved action execution cards.

---

## 3. Supported Upstream Servers

| Upstream ID | Name | Transport | Security Guardrails | Exposed Tools |
|---|---|---|---|---|
| `filesystem` | Sandboxed Filesystem | `stdio` | `FilesystemGuard`: Directory traversal rejection, null-byte blocking, symlink escape defense, Windows reserved name blocking, canonical containment. | `read_file`, `write_file`, `list_directory`, `search_files`, `get_file_info`, `echo`, `ping` |
| `postgres` | Resilient PostgreSQL | `stdio` | `SQLSecurityGuard`: AST SQL parsing (`sqlparse`), strict `SELECT` whitelist, stacked query blocking, read-only transaction isolation. Auto-fallback to embedded SQLite. | `list_tables`, `describe_table`, `execute_query` |
| `github` | GitHub Integration | `stdio` | REST API proxy with token sanitization, timeout handling, and rate limiting. | `get_repository`, `list_issues`, `search_repositories` |
| `<custom>` | Custom Upstream | `stdio` or `streamable_http` | Dynamically registered via API/Dashboard. Command whitelist for stdio; SSRF/DNS rebinding validation for HTTP. | Dynamic discovery via `tools/list` |

---

## 4. Supported Transports

### Downstream Clients (Client to ToolBridge)
- **`stdio` (Standard Input/Output):** Pure JSON-RPC 2.0 frames over stdin/stdout for desktop AI clients (Claude Desktop, Cursor). All logging is piped strictly to stderr to prevent stream corruption.
- **`HTTP REST` (Management API):** High-performance asynchronous REST endpoints (`POST /api/v1/tools/invoke`) for autonomous agents (TermiCode AI) and web applications.

### Upstream Servers (ToolBridge to Upstream)
- **`stdio` (Local Subprocesses):** Spawns local MCP server processes with isolated environment variables.
- **`streamable_http` (Remote HTTP MCP):** Implements modern MCP Streamable HTTP transport over HTTPS.
- ⚠️ **Server-Sent Events (SSE) Upstream Transport is NOT Supported:** Phase 5C (SSE) was intentionally excluded. SSE endpoints are rejected at registration with an informative error message.

---

## 5. Security Architecture & Defense-in-Depth

```
[ Incoming Request ]
        │
        ▼
[ Layer 1: Credential Validation ] ─── 401 if missing / invalid / placeholder
        │
        ▼
[ Layer 2: Sliding Window Rate Limiter ] ─── 429 if exceeded (120 req/min)
        │
        ▼
[ Layer 3: RBAC Authorization ] ─── 403 if Readonly attempts SENSITIVE tool
        │
        ▼
[ Layer 4: Pre-flight JSON Schema Validation ] ─── 400 if arguments violate schema
        │
        ▼
[ Layer 5: Specialized Security Guards ] ─── 400 if Path Traversal / SQL Injection
        │
        ▼
[ Layer 6: SSRF & DNS Rebinding Defense ] ─── Blocked if private IP / cloud metadata
        │
        ▼
[ Layer 7: Secret Scrubbing & SQLite Audit ] ─── Passwords & Tokens masked as ***REDACTED***
```

### 1. Zero Hardcoded Credentials & Startup Validation
ToolBridge contains zero static fallback API keys or default credentials. Startup validation (`validate_startup_credentials()`) immediately halts execution if `TOOLBRIDGE_ADMIN_KEY`, `TOOLBRIDGE_OPERATOR_KEY`, or `TOOLBRIDGE_READONLY_KEY` are missing, shorter than 32 characters, or set to insecure placeholders.

### 2. Encryption at Rest (Fernet)
All sensitive environment variables and HTTP authorization headers configured for upstream servers are encrypted at rest using AES-128-CBC via Fernet (`CryptoManager`). Credentials are decrypted strictly in memory at the moment child processes are spawned.

### 3. Transport-Level SSRF & TOCTOU DNS Rebinding Defense
To prevent attackers from using upstream Streamable HTTP connections to probe internal networks:
- **Strict HTTPS Enforcement:** Public endpoints must use `https://`. Plain HTTP is prohibited for public domains. Plain HTTP is permitted only for loopback (`127.0.0.1`) during local development when `TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true`.
- **Pre-Dial Hostname Resolution:** Resolves target hostnames using `socket.getaddrinfo()`. Rejects loopback, private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), cloud metadata (`169.254.169.254`, `metadata.google.internal`), and RFC 6052 IPv6 NAT64 translations.
- **Direct IP Literal Dialing:** `SSRFProtectedNetworkBackend` connects the TCP socket directly to the validated IP literal, eliminating the Time-of-Check to Time-of-Use DNS race condition.
- **Socket Peer Verification:** After TCP handshake, `stream.get_extra_info("server_addr")` verifies that the actual connected remote peer matches the authorized IP.
- **Redirect Interception & Credential Isolation:** Intercepts `3xx` redirects, validates redirect target URLs against SSRF policies, and strips `Authorization` headers on cross-origin redirects.

---

## 6. Quickstart Guide

### Option A: One-Click Launchers (Recommended)

#### Windows
```cmd
start.bat
```
*(Verifies virtualenv, auto-bootstraps `.env` from template, polls `/health/live`, and launches both Gateway and Dashboard).*

#### Linux / macOS
```bash
chmod +x start.sh
./start.sh
```

#### Unified CLI / Interactive Menu
```bash
python run_demo.py
# Or launch individual components:
python run_demo.py api        # FastAPI Gateway (Port 8000)
python run_demo.py dashboard  # Streamlit Dashboard (Port 8501)
python run_demo.py check      # System component diagnostics
```

---

### Option B: Manual Setup

1. **Clone and create virtual environment:**
   ```bash
   git clone https://github.com/your-org/toolbridge.git
   cd toolbridge
   python -m venv .venv
   # Windows: .\.venv\Scripts\activate
   # Linux/macOS: source .venv/bin/activate
   pip install --upgrade pip
   pip install -e ".[all,dev]"
   ```

2. **Configure environment:**
   ```bash
   cp .env.example .env
   ```
   Generate secure 32+ character keys:
   ```bash
   python -c "import secrets; print('TOOLBRIDGE_ADMIN_KEY=' + secrets.token_urlsafe(32))"
   python -c "import secrets; print('TOOLBRIDGE_OPERATOR_KEY=' + secrets.token_urlsafe(32))"
   python -c "import secrets; print('TOOLBRIDGE_READONLY_KEY=' + secrets.token_urlsafe(32))"
   ```
   Populate these keys in `.env`.

3. **Start Gateway API:**
   ```bash
   python -m toolbridge.api.app
   ```
   Interactive Swagger documentation: 👉 **`http://127.0.0.1:8000/docs`**

4. **Start Streamlit Dashboard:**
   ```bash
   streamlit run src/toolbridge/dashboard/app.py
   ```
   Observability dashboard: 👉 **`http://127.0.0.1:8501`**

---

## 7. TermiCode AI Integration & One-Click Pairing

ToolBridge natively integrates with **TermiCode AI** as its enterprise tool gateway.

### 1-Click Automated Pairing
Run the pairing tool from either repository:
```bash
python -m toolbridge.pair --target termicode
```
The pairing CLI:
1. Locates TermiCode AI in sibling or workspace directories.
2. Creates an automatic timestamped backup of TermiCode configuration.
3. Performs a non-destructive merge into `.env` (`TERMICODE_TOOLBRIDGE_ENABLED=true`).
4. Generates `.termicode/toolbridge_servers.json` with operator credentials.
5. Verifies live connection to ToolBridge.
*(Rollback available anytime with `python -m toolbridge.pair --target termicode --rollback`).*

### TermiCode CLI Commands
```bash
# List configured ToolBridge servers
termicode toolbridge list-servers

# Discover namespaced tools exposed by ToolBridge
termicode toolbridge list-tools

# Inspect tool schema
termicode toolbridge inspect-tool filesystem__read_file

# Execute tool through ToolBridge
termicode toolbridge call-tool default filesystem__read_file -j '{"path": "sample.txt"}' --yes
```

---

## 8. Configuration Reference

| Environment Variable | Default | Security Requirement / Description |
|---|---|---|
| `TOOLBRIDGE_ADMIN_KEY` | *(Required)* | 32+ chars. Full administrative access to server configuration and all tools. |
| `TOOLBRIDGE_OPERATOR_KEY` | *(Required)* | 32+ chars. Standard agent role. Access to safe tools and state mutations. |
| `TOOLBRIDGE_READONLY_KEY` | *(Required)* | 32+ chars. Read-only role. Destructive/sensitive tools return HTTP 403. |
| `TOOLBRIDGE_ENCRYPTION_KEY` | *(Auto-derived)* | 32-byte Fernet key. Encrypts sensitive environment variables at rest. |
| `TOOLBRIDGE_SQLITE_URL` | `sqlite+aiosqlite:///./data/toolbridge.db` | Path to persistent SQLite database for audit logs and server entities. |
| `TOOLBRIDGE_API_HOST` | `127.0.0.1` | Loopback bind host for FastAPI management service. |
| `TOOLBRIDGE_API_PORT` | `8000` | Port for FastAPI management service (also checks `PORT`). |
| `TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS` | `false` | Set `true` **only** in local dev to allow HTTP/loopback upstream servers. |
| `TOOLBRIDGE_ALLOWED_COMMANDS` | `""` | Comma-separated whitelist of allowed executables for stdio upstreams. |
| `FILESYSTEM_SANDBOX_ROOT` | `./workspace_sandbox` | Strict filesystem boundary for filesystem MCP server operations. |
| `POSTGRES_READONLY_HOST` | `localhost` | Host for read-only PostgreSQL pool (falls back to SQLite sample DB). |
| `GITHUB_PERSONAL_ACCESS_TOKEN` | `""` | Optional personal access token for GitHub MCP upstream proxy. |

---

## 9. REST API Reference

| Method | Endpoint | Auth Role | Description |
|---|---|---|---|
| `GET` | `/health/live` | None | Process liveness probe. Returns HTTP 200 `{"status": "alive"}`. |
| `GET` | `/health/ready` | None | Gateway readiness probe. Checks DB, manager, and upstream connections. |
| `GET` | `/health` | None | Backward-compatible health endpoint with component metadata. |
| `GET` | `/api/v1/tools` | Any Valid Role | Discover all available namespaced tools with JSON input schemas. |
| `POST` | `/api/v1/tools/invoke` | Operator / Admin | Execute a tool through the governed gateway pipeline. |
| `GET` | `/api/v1/tools/inspect/{name}` | Any Valid Role | Inspect JSON schema and sensitivity tier of a specific tool. |
| `GET` | `/api/v1/servers` | Admin | List all registered upstream servers, status, and tool counts. |
| `POST` | `/api/v1/servers` | Admin | Register and persist a new upstream server (stdio or streamable_http). |
| `PUT` | `/api/v1/servers/{id}` | Admin | Update configuration parameters of an existing upstream server. |
| `POST` | `/api/v1/servers/{id}/enable` | Admin | Enable an upstream server and trigger background connection. |
| `POST` | `/api/v1/servers/{id}/disable` | Admin | Disable an upstream server and terminate active workers. |
| `POST` | `/api/v1/servers/{id}/connect` | Admin | Manually trigger connection/reconnection to an upstream server. |
| `DELETE` | `/api/v1/servers/{id}` | Admin | Permanently delete an upstream server and unregister its tools. |
| `GET` | `/api/v1/assistant/status` | Any Valid Role | Check assistant operational copilot status and provider. |
| `POST` | `/api/v1/assistant/chat` | Any Valid Role | Conversational assistant with tool discovery context. |
| `POST` | `/api/v1/assistant/action` | Admin | Execute human-approved action card generated by assistant. |

---

## 10. Streamlit Observability Dashboard

Launch via `streamlit run src/toolbridge/dashboard/app.py`:

1. **📊 Overview:** Key telemetry (total calls, success rate, denied attempts, average latency, and architectural multiplexing diagram).
2. **🖥️ MCP Servers:** Add, edit, toggle (Enable / Disable), reconnect, and delete stdio or Streamable HTTP upstream servers. Credentials remain masked.
3. **🛠️ Tool Explorer:** Filter tools by server, view input schemas, and execute 1-click test scenarios (List Directory, Path Traversal Test, SQL Injection Test).
4. **📜 Execution History:** Live searchable SQLite audit log table with duration, role, upstream, and sanitized response payloads.
5. **🛡️ Approval Requests:** Interactive review queue for sensitive tool invocations requiring human authorization.
6. **🔒 Security & Access:** RBAC policy inspector and sensitivity tier classification matrix.
7. **🤖 TermiCode Integration:** Live companion connection status, pairing instructions, and token configuration.
8. **⚙️ Settings:** Gateway configuration inspector, rate limiting rules, and database connection status.

*Offline Gateway Handling:* If the FastAPI backend is offline, the dashboard displays a clear "Gateway Backend Offline" warning and disables invocation controls, preventing silent fallback execution.

---

## 11. Automated Testing & Quality Verification

ToolBridge maintains a comprehensive automated test suite consisting of unit tests, security penetration tests, and end-to-end integration tests:

```bash
# Run complete test suite
pytest -v

# Run only security penetration tests
pytest tests/security/ -v

# Run integration tests
pytest tests/integration/ -v

# Run Ruff linter
ruff check .
```

### Verified Test Baseline (Phase 5D)
```text
======================= 286 passed in 313.07s =======================
All checks passed! (Ruff: 0 errors)
```

- **Unit Tests (101 tests):** Cryptography, rate limiter, registry, router, sanitizer, baseline SDK, SSRF validation.
- **Security Tests (130 tests):** Credential hardening, path traversal containment, SQL AST injection defense, SSRF & TOCTOU DNS rebinding, redirect credential isolation, web template secret protection.
- **Integration Tests (40 tests):** End-to-end gateway proxy, stdio filesystem/postgres servers, health probes, persistent server lifecycle, Streamable HTTP transport, TermiCode pairing.
- **Assistant Tests (15 tests):** Prompt injection containment, role gating, context assembly, proposal execution.

---

## 12. Troubleshooting Guide

| Issue | Cause | Resolution |
|---|---|---|
| **Startup fails with "Missing required credentials"** | `.env` file is missing or API keys are empty / too short. | Generate 32+ char keys with `python -c "import secrets; print(secrets.token_urlsafe(32))"` and set them in `.env`. |
| **Port 8000 already in use** | Another process is occupying port 8000. | Set `TOOLBRIDGE_API_PORT=8080` (or another port) in `.env` or use `python run_demo.py api`, which auto-detects free ports. |
| **Streamable HTTP connection fails with `SSRFProtectionError`** | Target endpoint resolves to a private IP or uses plain HTTP. | Public endpoints must use HTTPS. For local development, set `TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true` in `.env`. |
| **Tool execution returns HTTP 403 Forbidden** | Client authenticated with Readonly key attempting sensitive tool. | Use `TOOLBRIDGE_OPERATOR_KEY` or `TOOLBRIDGE_ADMIN_KEY` for state-mutating tools (`filesystem__write_file`). |
| **PostgreSQL upstream shows fallback warning** | Local PostgreSQL instance not running on port 5432. | ToolBridge automatically activates its built-in SQLite fallback (`./data/sample_postgres.db`). No action needed for demo. |
| **Dashboard shows "Gateway Backend Offline"** | Streamlit started before FastAPI backend. | Start the backend via `python -m toolbridge.api.app` or use `start.bat` which waits for the gateway readiness probe. |

---

## 13. Honest Production Readiness & Known Limitations

To maintain engineering integrity, the following architectural boundaries are explicitly noted:

1. **In-Memory Rate Limiting:** The `SlidingWindowRateLimiter` operates in-memory on a single Python process with automatic key eviction to bound memory. Multi-node clusters behind a load balancer require a distributed Redis token-bucket implementation.
2. **SSE Transport Unsupported:** Server-Sent Events (SSE) upstream transport is intentionally unsupported (Phase 5C skipped). Upstream servers must use stdio or Streamable HTTP.
3. **Local Executable Permissions:** `stdio` upstream servers spawn child processes on the host. The host must permit running Python subprocesses, and commands are validated against `TOOLBRIDGE_ALLOWED_COMMANDS`.
4. **SQLite Storage:** Audit logs and persistent server configurations use SQLite (`aiosqlite`) with WAL mode. For extreme write concurrency (>10,000 logs/sec), migrate `TOOLBRIDGE_SQLITE_URL` to PostgreSQL.

---

## 14. Portfolio Demonstration Guide

For a structured demonstration walkthrough showcasing:
- Multi-server tool discovery
- Authorized agent execution
- Real-time SQLite audit inspection
- RBAC 403 authorization denies
- Path traversal & SQL injection blocking
- Streamable HTTP & DNS rebinding defense

See: 👉 **[`DEMO.md`](DEMO.md)**

---

## 15. License & Contributing

- **License:** MIT License. See [LICENSE](LICENSE) for details.
- **Contributions:** Pull requests are welcome. Ensure all contributions pass `ruff check .` and `pytest -v` with 100% compliance before submitting.
