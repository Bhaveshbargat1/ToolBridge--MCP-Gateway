# ToolBridge: Enterprise MCP Gateway — Technical Audit & System Assessment (Phase 0)

**Project Name:** ToolBridge – Enterprise Model Context Protocol (MCP) Gateway  
**Repository Location:** `D:\Personal Projects\Toolbridge - mcp gateway`  
**Audit Date:** November 2026  
**Auditor:** Senior Python Backend Engineer, MCP Protocol Engineer, Software Architect & Technical Auditor  
**Audit Status:** Phase 0 Completed  
**Git Safety Branch:** `backup-phase0-audit` (Commit: `39fc87e`)  
**Application Source Status:** Strictly Preserved (Zero application code modified or deleted)

---

## Executive Summary

ToolBridge is an enterprise-grade Model Context Protocol (MCP) gateway and security reverse proxy built with **Python 3.12**, the **official Model Context Protocol Python SDK (`mcp==2.3.0`)**, **FastAPI (`0.162.2`)**, and **SQLModel (`0.0.48`)**. Its core architectural purpose is to act as a secure, multiplexed intermediary between downstream AI coding agents (such as Claude Desktop or TermiCode AI) and heterogeneous backend infrastructure tools (Filesystem, PostgreSQL, and GitHub).

The codebase comprises **6,872 lines of production Python across 50 files** and **3,816 lines of automated tests across 32 files**. The automated test suite executes **209 tests with 100% passing results (0 failures, 0 skipped) in 97.23 seconds**, and passes static lint analysis (`ruff check`) with zero errors.

### Overall System Assessment
ToolBridge is **not** a placeholder prototype or toy wrapper; it is an advanced, functioning engineering gateway implementing low-level JSON-RPC protocol handling, AST SQL inspection, sandboxed filesystem path resolution, and task-isolated client lifecycle management. However, several critical architectural silos, security defaults, and integration friction points prevent it from being production-reliable and beginner-friendly:

1. **In-Process Execution Bypass in Dashboard:** When the FastAPI service is unreachable or unconfigured, the Streamlit dashboard silently falls back to directly instantiating upstream server classes in-process, bypassing the gateway router, rate limiter, policy checks, and schema validation.
2. **Process-Local State Silos:** The downstream MCP Stdio gateway (`toolbridge.server.gateway`) and the FastAPI Management API (`toolbridge.api.app`) run in separate OS processes with completely independent in-memory `ServerRegistry` and `MCPClientManager` instances. Dynamically adding an upstream server via REST does not propagate to active MCP clients.
3. **Insecure Default Fallbacks & Client Secret Exposure:** The FastAPI CLI entrypoint injects static, hardcoded API keys when environment variables are omitted, and the web frontend injects active API keys into the client DOM in non-production environments.
4. **TermiCode AI Integration Friction:** While TermiCode AI already possesses a complete client stub (`termicode.tools.toolbridge`), communication fails out of the box with HTTP 401 because `TERMICODE_TOOLBRIDGE_API_KEY` is unpopulated and ToolBridge lacks a streamlined pairing mechanism.
5. **Transport Support Limitations:** Upstream connection management currently supports only `stdio` subprocesses; network transports (`sse` and `streamable_http`) are stubbed out and reject connections at runtime.

---

## TASK 1: Repository Inspection

### 1.1 Complete Folder Structure

```text
D:\Personal Projects\Toolbridge - mcp gateway/
├── .env                              # Local runtime configuration (contains active keys)
├── .env.example                      # Template configuration with documentation
├── .gitignore                        # Git ignore patterns
├── pyproject.toml                    # PEP 621 project configuration & tool settings
├── requirements.txt                  # Production runtime dependencies
├── requirements-dev.txt              # Testing and static analysis dependencies
├── Dockerfile                        # Gateway container definition
├── Dockerfile.dashboard              # Streamlit dashboard container definition
├── render.yaml                       # Multi-service Render deployment blueprint
├── README.md                         # Project documentation and architectural overview
├── CURRENT_ARCHITECTURE.md           # Architecture notes
├── PROBLEM_REPORT.md                 # Defect and security vulnerability catalog
├── PROJECT_AUDIT.md                  # Preliminary audit review
├── REBUILD_ROADMAP.md                # Proposed evolution blueprint
├── INTEGRATION.md                    # TermiCode AI integration contract specification
├── MCP_DOCS.md                       # Protocol specification notes
├── data/                             # SQLite persistent database storage
│   └── toolbridge.db                 # SQLite database file (WAL mode)
├── workspace_sandbox/                # Dedicated filesystem sandbox directory
├── scripts/                          # Auxiliary administrative and benchmarking scripts
│   ├── benchmark_performance.py      # Latency and throughput benchmarking
│   ├── generate_docs_pdf.py          # Documentation PDF compiler
│   ├── generate_simple_guide_pdf.py  # User guide PDF generator
│   └── setup_postgres_db.sql         # Demo PostgreSQL schema and seed data
├── src/toolbridge/                   # Core production package (6,872 LOC)
│   ├── __init__.py                   # Package metadata (__version__ = "0.1.0")
│   ├── api/                          # FastAPI management and REST execution layer
│   │   ├── app.py                    # Application factory, lifespan, CORS, and static mount
│   │   ├── auth.py                   # Constant-time API key verification & role extraction
│   │   ├── dependencies.py           # FastAPI dependency injection providers
│   │   ├── routes/                   # HTTP Route handlers
│   │   │   ├── assistant.py          # AI copilot chat and action confirmation endpoints
│   │   │   ├── audit.py              # Audit log retrieval and test seeding endpoints
│   │   │   ├── health.py             # Liveness and readiness health checks
│   │   │   ├── servers.py            # Upstream server configuration CRUD
│   │   │   └── tools.py              # Tool catalog discovery and invocation endpoint
│   │   └── static/                   # Embedded single-page web dashboard
│   │       └── index.html            # Web Control Center (Tailwind CSS + Vanilla JS)
│   ├── assistant/                    # Operational AI Assistant subsystem
│   │   ├── context.py                # XML prompt context builder with secret scrubbing
│   │   ├── provider.py               # LLM provider interface and deterministic fallback
│   │   └── service.py                # Assistant orchestration and Phase C action gating
│   ├── client/                       # MCP Client Subsystem (Upstream multiplexer)
│   │   ├── discovery.py              # Dynamic tool introspection and namespacing
│   │   ├── manager.py                # Worker-task lifecycle manager & cancel scope isolation
│   │   └── registry.py               # In-memory thread-safe server & tool registry
│   ├── dashboard/                    # Streamlit Observability & Control Dashboard
│   │   ├── app.py                    # Multi-tab Streamlit dashboard (1,263 LOC)
│   │   └── seed_data.py              # Synthetic audit log generator for demonstrations
│   ├── db/                           # Database & persistence layer
│   │   └── session.py                # Async SQLAlchemy engine, WAL pragmas & session generator
│   ├── models/                       # Domain data models (Pydantic v2 & SQLModel)
│   │   ├── assistant.py              # Copilot request/response and proposed action models
│   │   ├── audit.py                  # AuditLogRecord SQLModel table definition
│   │   ├── server.py                 # UpstreamServerConfig & UpstreamServerInfo models
│   │   └── tool.py                   # NamespacedTool domain model
│   ├── router/                       # Tool routing & schema validation
│   │   └── dispatcher.py             # ToolRouter with compiled jsonschema validator cache
│   ├── security/                     # Security policies and defense-in-depth guards
│   │   ├── audit_service.py          # Asynchronous audit event recorder
│   │   ├── policy.py                 # RBAC engine (Admin/Operator/Readonly) and sensitivity
│   │   ├── rate_limiter.py           # In-memory sliding-window rate limiter
│   │   ├── sanitizer.py              # High-performance regex secret and token scrubber
│   │   └── guards/                   # Domain-specific sandboxing guards
│   │       ├── filesystem.py         # Path traversal, symlink escape & Windows device guard
│   │       └── sql.py                # AST SQL query validator enforcing read-only SELECT
│   ├── server/                       # Downstream MCP Gateway Server
│   │   └── gateway.py                # ToolBridgeGatewayServer (low-level stdio MCP server)
│   └── upstreams/                    # Built-in reference upstream MCP servers
│       ├── filesystem/server.py      # Restricted Filesystem MCP server (617 LOC)
│       ├── postgres/                 # PostgreSQL MCP server with dual backends (711 LOC)
│       │   ├── backend.py            # Asyncpg and SQLite test backends
│       │   └── server.py             # Postgres MCP server implementation
│       └── github/server.py          # GitHub REST MCP client wrapper (321 LOC)
└── tests/                            # Automated test suite (3,816 LOC across 32 files)
    ├── assistant/                    # Assistant safety, context, and role-gating tests (7 files)
    ├── integration/                  # End-to-end gateway, client, API, and server tests (9 files)
    ├── security/                     # Path traversal, SQL injection, CORS, and auth tests (6 files)
    └── unit/                         # Unit tests for policy, limiter, registry, sanitizer (8 files)
```

---

### 1.2 Module-by-Module Technical Inspection

#### 1.2.1 FastAPI Management Application (`src/toolbridge/api/`)
- **Application Factory (`app.py`):** Uses an asynchronous `lifespan` context manager to initialize the SQLite database (`init_db()`), register default upstream servers (`filesystem`, `postgres`, `github`), and initiate parallel connection handshakes (`manager.connect_all()`).
- **CORS Middleware:** Configured with dynamic regex support for Render deployments (`^https://.*\.onrender\.com$`) and disables credentials if a wildcard origin (`*`) is present.
- **Request Logging:** Custom HTTP middleware logs start, completion status, and duration in milliseconds without logging sensitive HTTP headers or authorization tokens.
- **Static Frontend Mount:** Mounts `api/static/index.html` at `GET /` to provide a zero-dependency web interface.
- **Authentication & RBAC (`auth.py`):** Enforces dual-header extraction (`X-API-Key` or `Authorization: Bearer <key>`). Compares incoming keys in constant time using `hmac.compare_digest` against three environment-configured roles:
  - `TOOLBRIDGE_ADMIN_KEY` -> `UserRole.ADMIN`
  - `TOOLBRIDGE_OPERATOR_KEY` -> `UserRole.OPERATOR`
  - `TOOLBRIDGE_READONLY_KEY` -> `UserRole.READONLY`
  Validates that keys are >= 32 characters and rejects known insecure placeholders.

#### 1.2.2 Downstream MCP Server Implementation (`src/toolbridge/server/gateway.py`)
- **Protocol Adherence:** Implements `mcp.server.lowlevel.Server` adhering directly to the official MCP specification.
- **Dynamic Tool Listing (`_handle_list_tools`):** Queries `ServerRegistry.get_all_tools()`, converts them to official `mcp.types.Tool` schemas, and enforces cursor-based pagination (page size 50).
- **Tool Interception (`_handle_call_tool`):** Intercepts downstream tool execution requests, applies RBAC checks based on `TOOLBRIDGE_STDIO_ROLE`, and dispatches the call through `ToolRouter`.
- **Stdio Transport:** Runs over standard input/output using `mcp.server.stdio.stdio_server()`. Redirects all internal Python logging strictly to `sys.stderr` to prevent JSON-RPC protocol corruption on `stdout`.

#### 1.2.3 MCP Client Subsystem & Upstream Pooling (`src/toolbridge/client/`)
- **Task-per-Server Ownership Pattern (`manager.py`):** Solves the known AnyIO cancellation scope defect (`Attempted to exit cancel scope in a different task`) by spawning a single dedicated asyncio task (`_run_upstream_worker`) per upstream server. The worker enters `stdio_client` and `ClientSession` within its own task boundary and remains alive until signaled via an `asyncio.Event`.
- **Tool Discovery & Namespacing (`discovery.py`):** Dynamically calls `session.list_tools()`, auto-paginates next cursors, and namespaces all tools in the format:
  $$\text{namespaced\_name} = \text{server\_id} + \text{"\_\_"} + \text{original\_name}$$
  If the combined identifier exceeds 64 characters, it deterministically truncates the string and appends an 8-character SHA256 hash to remain within identifier length limits.
- **Server Registry (`registry.py`):** In-memory catalog maintaining server configurations, connection states (`DISCONNECTED`, `CONNECTING`, `CONNECTED`, `FAILED`), and tool indexes protected by an `asyncio.Lock`.

#### 1.2.4 Tool Routing & Pre-Flight Validation (`src/toolbridge/router/dispatcher.py`)
- **Compiled Schema Cache:** Pre-compiles and caches `jsonschema` validator classes per tool, eliminating recompilation overhead on high-frequency invocations.
- **Pre-Flight Validation:** Validates incoming arguments against the tool's `input_schema` before forwarding requests to the upstream subprocess. If validation fails, it rejects the call immediately with an explanatory `ValidationError` rather than crashing the upstream server.
- **Fallback Name Resolution:** Transparently resolves un-namespaced tool names (e.g. `echo` -> `filesystem__echo`) when unique.

#### 1.2.5 Security, Governance & Guards (`src/toolbridge/security/`)
- **Filesystem Security Jail (`guards/filesystem.py`):** Enforces strict canonical containment inside `./workspace_sandbox`. Rejects null-byte poisoning, directory traversal sequences (`../`), symlink escapes, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
- **AST SQL Security Guard (`guards/sql.py`):** Tokenizes queries using `sqlparse` and normalizes text via Unicode NFKC. Strictly allows only single-statement `SELECT` queries (or CTEs). Disallows all DDL (`CREATE`, `DROP`, `ALTER`), DML (`INSERT`, `UPDATE`, `DELETE`), administrative procedures (`SET_CONFIG`, `PG_SLEEP`), row-locking (`FOR UPDATE`, `FOR SHARE`), and SQLite commands (`ATTACH`, `PRAGMA`).
- **Sliding-Window Rate Limiter (`rate_limiter.py`):** Tracks invocation timestamps using double-ended queues (`deque`) per caller ID. Executes $O(1)$ amortized eviction with a periodic cleanup pass to prevent unbounded memory growth under high caller cardinality.
- **Secret Sanitizer (`sanitizer.py`):** High-performance regex engine that scrubs Bearer tokens, GitHub personal access tokens (`ghp_`, `github_pat_`), AWS keys, private keys, and high-entropy secrets from logs, responses, and assistant prompts.

#### 1.2.6 Database & SQLModel Persistence (`src/toolbridge/db/` & `src/toolbridge/models/`)
- **Engine Configuration (`db/session.py`):** Creates an asynchronous SQLAlchemy engine using `aiosqlite`. Automatically configures SQLite WAL (Write-Ahead Logging) mode and a 5,000ms busy timeout upon connection.
- **Audit Table (`models/audit.py`):** Defines `AuditLogRecord`, indexing `(tool_name, timestamp)`, `(status, timestamp)`, and `(caller_id, timestamp)` for performant dashboard filtering and security investigations.

#### 1.2.7 Operational AI Assistant (`src/toolbridge/assistant/`)
- **Architecture:** Provides an embedded operational copilot to diagnose errors and explain tools.
- **Prompt Grounding (`context.py`):** Injects live gateway context formatted inside XML tags (`<context>`, `<tools>`, `<servers>`), scrubbing all secrets prior to prompt construction.
- **Injection Defense:** Wraps user input in strict untrusted blocks and includes explicit system prompt directives commanding the LLM to ignore jailbreak attempts or privilege escalation prompts.
- **Phase C Human-in-the-Loop Actions:** For sensitive configuration modifications, the assistant formulates a `ProposedAction` stored in memory with a 15-minute expiration; actions cannot execute without explicit confirmation from an authorized user (`POST /api/v1/assistant/actions/{id}/execute`).

#### 1.2.8 Frontend Dashboards
1. **Streamlit Control Plane (`dashboard/app.py`):** A comprehensive 1,263-line operational UI featuring real-time health metrics, active tool explorer, interactive tool execution playground, audit log visualizer, and assistant chat interface.
2. **Web Control Center (`api/static/index.html`):** A lightweight single-page application served directly by FastAPI, utilizing Tailwind CSS, JetBrains Mono, and FontAwesome for monitoring and testing without running Streamlit.

---

## TASK 2: Dependency & Environment Audit

### 2.1 Dependency Matrix

| Dependency Package | Specified Range (`pyproject.toml`) | Active Installed Version | Purpose & Architecture Role | Compatibility Status |
| :--- | :--- | :--- | :--- | :--- |
| **Python Runtime** | `>=3.12` | **3.12.10** | Core language runtime | Fully Compatible |
| **mcp** | `>=2.3.0` | **2.3.0** | Official Model Context Protocol SDK | Fully Compatible (v2 SDK) |
| **mcp-types** | `>=2.3.0` | **2.3.0** | Typed protocol definitions | Fully Compatible |
| **fastapi** | `>=0.115.0` | **0.162.2** | Management REST API framework | Fully Compatible |
| **uvicorn** | `>=0.30.0` | **0.54.0** | ASGI web server | Fully Compatible |
| **sqlmodel** | `>=0.0.22` | **0.0.48** | Database ORM (SQLAlchemy 2.1.8 wrapper) | Fully Compatible |
| **aiosqlite** | `>=0.20.0` | **0.22.1** | Asynchronous SQLite driver | Fully Compatible |
| **pydantic** | `>=2.10.0` | **2.14.3** | Schema validation & domain modeling | Fully Compatible (v2) |
| **pydantic-settings**| `>=2.6.0` | **2.16.2** | Environment settings management | Fully Compatible |
| **sqlparse** | `>=0.5.0` | **0.6.1** | AST SQL parser for read-only guard | Fully Compatible |
| **jsonschema** | `>=4.23.0` | **4.26.0** | Input schema validation | Fully Compatible |
| **streamlit** | `>=1.40.0` | **1.67.0** | Admin dashboard control plane | Fully Compatible |
| **httpx** | `>=0.28.0` | **0.28.1** | Async HTTP client for GitHub & testing | Fully Compatible |
| **pytest** | `>=8.3.0` | **9.2.0** | Test runner framework | Fully Compatible |
| **pytest-asyncio** | `>=0.24.0` | **1.4.1.post1**| Async test fixtures and event loop scope | Fully Compatible |
| **ruff** | `>=0.8.0` | **0.17.4** | Linter & static analysis tool | Fully Compatible |

### 2.2 Dependency Observations & Compatibility Checks
- **No Dependency Conflicts:** Package versions installed in the virtual environment (`.venv`) satisfy all constraints in `pyproject.toml` and `requirements.txt`.
- **MCP SDK v2 Native:** The project imports directly from `mcp.server.lowlevel`, `mcp.client.session`, `mcp.client.stdio`, and `mcp.types`. It does not rely on outdated v1 or unmaintained third-party MCP packages.
- **SQLModel / SQLAlchemy 2.0 Compatibility:** SQLModel `0.0.48` runs cleanly on SQLAlchemy `2.1.8`, using `AsyncSession` and `create_async_engine` without legacy 1.x query syntax warnings.

### 2.3 Environment Configuration Inventory

| Environment Variable | Default Value | Role / Security Significance | Audit Assessment |
| :--- | :--- | :--- | :--- |
| `TOOLBRIDGE_ENVIRONMENT` | `development` | Switches production security behaviors | Controls DOM key injection and TLS enforcement |
| `TOOLBRIDGE_API_HOST` | `127.0.0.1` | Management REST API listening host | Safely bound to loopback by default |
| `TOOLBRIDGE_API_PORT` | `8000` | Management REST API port | Matches standard TermiCode default |
| `TOOLBRIDGE_ADMIN_KEY` | *(None / Required)* | 32+ char key granting full administrative access | Must be set; CLI entrypoint currently has hardcoded fallback |
| `TOOLBRIDGE_OPERATOR_KEY` | *(None / Required)* | 32+ char key granting safe + mutation tool execution | Used by agent integrations (TermiCode) |
| `TOOLBRIDGE_READONLY_KEY` | *(None / Required)* | 32+ char key granting safe read-only tools | Used for unprivileged querying |
| `TOOLBRIDGE_STDIO_ROLE` | `readonly` | Role assigned to stdio downstream client | Secure default (never defaults to admin) |
| `FILESYSTEM_SANDBOX_ROOT` | `./workspace_sandbox` | Canonical directory boundary for filesystem MCP server | Strictly guarded by `FilesystemGuard` |
| `TOOLBRIDGE_SQLITE_URL` | `sqlite+aiosqlite:///./data/toolbridge.db` | Audit database path | Uses WAL mode; lost if disk is ephemeral |
| `TOOLBRIDGE_RATE_LIMIT_PER_MINUTE` | `60` | Max tool calls allowed per caller per minute | In-memory limiter |
| `GITHUB_PERSONAL_ACCESS_TOKEN` | `""` | Upstream GitHub authentication token | Optional; GitHub server handles empty gracefully |

---

## TASK 3: Testing & Test Suite Execution

### 3.1 Verification Run Results
The test suite was executed against the active virtual environment using `pytest`:

```text
pytest tests/ -v
============================= 209 passed in 97.23s =============================
```

- **Total Tests Collected:** 209
- **Passing Tests:** 209 (100%)
- **Failing Tests:** 0
- **Skipped Tests:** 0
- **Lint Compliance:** `ruff check src tests` passed with 0 warnings or errors.

### 3.2 Test Suite Breakdown by Domain

| Category | Directory | Tests Count | Duration | Key Coverage Areas |
| :--- | :--- | :---: | :---: | :--- |
| **Assistant** | `tests/assistant/` | 15 | ~5.8s | Action proposal lifecycle, role gating, XML prompt assembly, prompt injection defense, secret redaction, deterministic fallback engine. |
| **Integration** | `tests/integration/` | 92 | ~52.4s | REST API routes, client manager lifecycles, downstream stdio proxying, filesystem server path bounds, PostgreSQL dual backends, GitHub hermetic tests, cursor pagination. |
| **Security** | `tests/security/` | 42 | ~24.1s | Path traversal attack corpus, Windows reserved device names, SQL AST mutation attacks, CTE injection, timing-attack resistance, CORS and TLS headers. |
| **Unit** | `tests/unit/` | 60 | ~14.9s | Registry state machines, sliding-window rate limit evictions, regex sanitizer patterns, jsonschema validation, SQLite WAL pragmas. |

### 3.3 Identified Test Gaps & Missing Test Scenarios
While test coverage for existing code is high, several critical operational scenarios are **missing**:
1. **Multi-Process Synchronization Tests:** No tests verify behavior when an external process dynamically registers a server via REST and attempts to query it through a concurrent Stdio gateway process.
2. **Network Transport Tests (`SSE` & `Streamable HTTP`):** The codebase declares `TransportType.SSE` and `TransportType.STREAMABLE_HTTP`, but zero tests exercise these transports because `manager.py` rejects them.
3. **Database URL Switching Tests:** No unit tests verify whether `get_engine(db_url)` cleanly disposes of and switches connections when a new URL is provided (which currently fails due to the global engine singleton).
4. **Streamlit UI Failure Boundary Tests:** No tests assert that the Streamlit dashboard gracefully displays a disconnected banner rather than crashing when FastAPI is offline.

---

## TASK 4: Architecture Report & Feature Classification

### 4.1 Existing Architecture Diagram

```mermaid
flowchart TD
    subgraph Clients["Downstream AI Clients & Tools"]
        CLI["TermiCode AI / External Agent\n(HTTP REST Client)"]
        Claude["Claude Desktop / IDE\n(MCP JSON-RPC over Stdio)"]
        AdminBrowser["Operator Browser\n(Web UI / Streamlit Dashboard)"]
    end

    subgraph Entrypoints["ToolBridge Gateway Entrypoints"]
        FastAPIApp["FastAPI Management Service\n(:8000 /api/v1)"]
        StdioGateway["ToolBridge Gateway Server\n(mcp.server.lowlevel: stdio)"]
        StreamlitUI["Streamlit Dashboard\n(:8501 Control Plane)"]
    end

    subgraph Governance["Governance & Security Core"]
        AuthModule["Constant-Time Auth\n(X-API-Key / Bearer RBAC)"]
        RateLimiter["Sliding-Window Rate Limiter\n(60 req/min deque)"]
        PolicyEngine["Policy Engine\n(Admin / Operator / Readonly)"]
        ToolRouter["ToolRouter Dispatcher\n(Pre-Flight JSONSchema Cache)"]
        Sanitizer["Secret Sanitizer\n(Regex Token Scrubber)"]
    end

    subgraph SubprocessPipes["Upstream Multiplexing Subsystem"]
        ClientManager["MCPClientManager\n(Task-per-Server Lifecycle Owners)"]
        Registry["ServerRegistry\n(In-Memory Server & Tool Catalog)"]
    end

    subgraph UpstreamServers["Upstream Subprocess MCP Servers"]
        FS_Server["Filesystem MCP Server\n(Guarded by FilesystemGuard)"]
        PG_Server["PostgreSQL MCP Server\n(Guarded by SQLSecurityGuard)"]
        GH_Server["GitHub MCP Server\n(Hermetic REST Adapter)"]
    end

    subgraph Storage["Persistence Layer"]
        SQLiteDB[("SQLite Database\ntoolbridge.db (WAL Mode)\nAuditLogRecord Table")]
        SandboxDir[("Workspace Sandbox Directory\n./workspace_sandbox")]
    end

    %% Client Connections
    CLI -->|"HTTP REST + X-API-Key"| FastAPIApp
    Claude -->|"JSON-RPC (stdio)"| StdioGateway
    AdminBrowser -->|"HTTP / Web UI"| FastAPIApp
    AdminBrowser -.->|"Streamlit UI"| StreamlitUI

    %% Gateway Flow
    FastAPIApp --> AuthModule
    AuthModule --> RateLimiter
    RateLimiter --> PolicyEngine
    PolicyEngine --> ToolRouter
    ToolRouter --> ClientManager

    StdioGateway --> PolicyEngine
    StdioGateway --> ToolRouter

    %% Dashboard Decoupled Gateway Flow (Phase 1)
    StreamlitUI -->|"HTTP REST (/api/v1/tools/invoke)\n(Zero In-Process Bypass)"| FastAPIApp

    %% Upstream Execution
    ClientManager --> Registry
    ClientManager -->|"stdio pipe"| FS_Server
    ClientManager -->|"stdio pipe"| PG_Server
    ClientManager -->|"stdio pipe"| GH_Server

    FS_Server --> SandboxDir
    ToolRouter -->|"Record Invocations"| SQLiteDB
    FastAPIApp --> Sanitizer
```

---

### 4.2 Feature Classification Matrix

| Feature / Subsystem | Implementation File(s) | Status | Detailed Technical Verdict |
| :--- | :--- | :---: | :--- |
| **Downstream Stdio MCP Server** | `server/gateway.py` | **WORKING** | Correctly implements low-level MCP JSON-RPC protocol, cursor pagination, and stdio role enforcement. |
| **Upstream Stdio Client Multiplexer** | `client/manager.py` | **WORKING** | Worker-task ownership model solves AnyIO cancellation leaks cleanly across multiple subprocesses. |
| **Tool Discovery & Namespacing** | `client/discovery.py` | **WORKING** | Discovers tools, follows pagination, and applies safe 64-character namespacing. |
| **Tool Pre-Flight Validation & Routing**| `router/dispatcher.py` | **WORKING** | Caches compiled JSONSchema validators and validates arguments prior to upstream dispatch. |
| **Role-Based Access Control (RBAC)** | `security/policy.py` | **WORKING** | Three clear tiers (`admin`, `operator`, `readonly`) with safe/sensitive classification and allowlist overrides. |
| **Filesystem Sandbox Jail** | `security/guards/filesystem.py` | **WORKING** | Strict canonical resolution inside `./workspace_sandbox`; blocks traversal, symlinks, and device names. |
| **AST SQL Security Guard** | `security/guards/sql.py` | **WORKING** | AST parsing via `sqlparse` prevents SQL injection, multi-statement injection, and data mutation. |
| **Audit Logging & Telemetry** | `models/audit.py`, `db/session.py` | **WORKING** | Records invocation duration, caller, role, and summary to indexed SQLite database in WAL mode. |
| **Secret Sanitization Engine** | `security/sanitizer.py` | **WORKING** | Scrubs Bearer tokens, GitHub tokens, and private keys from prompts and responses. |
| **AI Operational Assistant** | `assistant/service.py` | **WORKING** | Grounded XML prompts, injection containment, and Phase C human approval workflow. |
| **Multiple Server Connections** | `client/manager.py` | **PARTIALLY WORKING** | Connects multiple servers concurrently over `stdio`, but network transports (`sse`, `http`) are rejected. |
| **Sliding-Window Rate Limiter** | `security/rate_limiter.py` | **PARTIALLY WORKING** | Functional for a single process; cannot synchronize across multiple worker processes or survive restarts. |
| **Health & Readiness Check** | `api/routes/health.py` | **WORKING** | Separated in Phase 3: `GET /health/live` returns HTTP 200 without external dependencies; `GET /health/ready` evaluates database accessibility and upstream connections (returns HTTP 503 if unready); zero-configuration state distinguished cleanly. |
| **TermiCode AI Integration** | `termicode.tools.toolbridge` | **PARTIALLY WORKING** | Client contract is implemented and typed, but fails at runtime with HTTP 401 due to unconfigured keys. |
| **Beginner-Friendly Experience** | `dashboard/app.py`, `static/index.html`| **PARTIALLY WORKING** | Requires manual secret configuration; lacks an automated 1-click quickstart or interactive pairing flow. |
| **Process State Synchronization** | `server/gateway.py`, `api/app.py` | **BROKEN** | Stdio gateway and FastAPI run separate, desynchronized `ServerRegistry` instances in memory. |
| **Dashboard Invocation Pipeline** | `dashboard/app.py` | **WORKING** | Decoupled in Phase 1: All invocations route through `POST /api/v1/tools/invoke`. Direct upstream execution removed; clean HTTP 503 offline banner rendered when API is down. |
| **API Entrypoint Key Fallback** | `api/app.py` | **WORKING** | Hardened in Phase 2: Static fallback keys eliminated. `validate_startup_credentials()` fails fast if required keys are missing or insecure without leaking secrets. |
| **DOM Secret Injection** | `api/app.py`, `static/index.html` | **WORKING** | Hardened in Phase 2: Removed server-side key injection and `window.__TOOLBRIDGE_DEV_KEYS__`. Credentials stored strictly in ephemeral `sessionStorage`. |
| **Dynamic Server Persistence** | `client/registry.py` | **NOT IMPLEMENTED** | `ServerRegistry` is strictly in-memory; servers registered via `POST /api/v1/servers` vanish upon restart. |
| **Network MCP Transports (SSE/HTTP)**| `client/manager.py:129-134` | **NOT IMPLEMENTED** | Transports other than `stdio` log an error and mark the server as `FAILED`. |

---

### 4.3 Detailed Security & Defect Analysis

#### Critical Defects (P0 / P1)
1. **Issue P1-1: In-Process Execution Bypass in Streamlit Dashboard (`dashboard/app.py:320-357`) - [RESOLVED IN PHASE 1]**
   - *Previous Vulnerability:* If the Streamlit dashboard failed to connect to the FastAPI management service, it triggered `invoke_inprocess_tool()`, instantiating upstream servers within Streamlit's process and bypassing all pre-flight `jsonschema` validation, rate limiting, and RBAC policy evaluation.
   - *Phase 1 Resolution:* Completely removed `invoke_inprocess_tool()`, `_record_audit_event()`, and direct server imports. All tool executions now route through `invoke_api_tool()` to `POST /api/v1/tools/invoke`. If FastAPI is offline, the playground renders an explicit 503 "Gateway Backend Offline" warning box and disables the execution button, preserving 100% gateway governance.

2. **Issue P1-2: Hardcoded Default Credentials in CLI Entrypoint (`api/app.py:234-237`) - [RESOLVED IN PHASE 2]**
   - *Previous Vulnerability:* If `toolbridge.api.app` was launched without pre-configured environment variables, `main()` injected hardcoded static tokens into `os.environ`.
   - *Phase 2 Resolution:* Removed all fallback key assignments. Implemented `validate_startup_credentials()`, which validates all three keys on startup and fails fast with actionable setup guidance without exposing secrets.

3. **Issue P1-3: Active API Key Injection into Client DOM (`api/app.py:198-216`) - [RESOLVED IN PHASE 2]**
   - *Previous Vulnerability:* When `TOOLBRIDGE_ENVIRONMENT` was not `"production"`, `serve_index()` injected active administrative API keys into `<script id="tb-env-keys">`.
   - *Phase 2 Resolution:* Removed server-side script injection across all environments. Users enter keys into a dedicated modal stored strictly in this browser tab's ephemeral `sessionStorage` (with prominent security documentation); persistent `localStorage` saving was eliminated and stale keys are purged.

4. **Issue P1-4: Process-Local State Desynchronization (`server/gateway.py` vs `api/app.py`)**
   - *Vulnerability:* `run_gateway_stdio()` and `create_app()` each instantiate a fresh `ServerRegistry()` and `MCPClientManager()`.
   - *Impact:* Modifying servers via the REST API has zero effect on the Stdio gateway serving AI clients like Claude.
   - *Remediation:* Document single-process mode versus distributed mode. In the rebuild plan, unify state by persisting server definitions to SQLite or running the downstream MCP server as an internal task inside FastAPI's lifespan.

5. **Issue P1-5: False-Positive Health Check (`api/routes/health.py:26-35`) - [RESOLVED IN PHASE 3]**
   - *Previous Vulnerability:* `/health` returned HTTP 200 `"status": "healthy"` even if 0 upstream servers were connected.
   - *Phase 3 Resolution:* Split health checks into `/health/live` (lightweight process liveness) and `/health/ready` (evaluates real database connectivity and upstream MCP connection states). Returns HTTP 503 if required dependencies are unreachable, while cleanly distinguishing zero-configuration states. Legacy `/health` is preserved for backward compatibility.

---

### 4.4 TermiCode AI Integration Status & Defect Root Cause

#### How TermiCode Integrates
TermiCode AI contains a dedicated integration module located at:
`D:\Personal Projects\Termicode AI\src\termicode\tools\toolbridge.py`

TermiCode connects to ToolBridge using **synchronous HTTP REST requests** via Python's standard library `urllib.request`. It exposes:
- `ToolBridgeConfig`: Holds `api_url`, `api_key`, `role`, and `timeout_seconds`.
- `ToolBridgeClientStub`: Provides `check_health()`, `discover_tools()`, and `invoke_tool()`.
- `ToolBridgeServerManager`: Stores known servers in `.termicode/toolbridge_servers.json`.
- Dynamic Tool Generation: Generates typed Pydantic `BaseTool` instances for each discovered ToolBridge tool and registers them with TermiCode's `ToolRegistry`.
- Terminal CLI Commands: `termicode toolbridge add-server`, `list-servers`, `discover`, and `call`.

#### Why Integration Failed with HTTP 401
In TermiCode AI's `.env`, the configuration was:
```ini
TERMICODE_TOOLBRIDGE_ENABLED=false
TERMICODE_TOOLBRIDGE_API_URL=http://127.0.0.1:8000
TERMICODE_TOOLBRIDGE_API_KEY=""
TERMICODE_TOOLBRIDGE_ROLE=operator
```
When TermiCode attempted to query ToolBridge, it sent an empty `X-API-Key` header. ToolBridge's `api/auth.py` strictly rejected the call:
```text
Could not discover tools from ToolBridge server 'default': Authentication failed querying ToolBridge tools (HTTP 401). Check TERMICODE_TOOLBRIDGE_API_KEY.
```

**Root Cause:** ToolBridge requires a 32+ character key matching `TOOLBRIDGE_OPERATOR_KEY`, but there was no automatic pairing command or shared configuration helper to populate TermiCode's `.env`.

---

## TASK 5: Rebuild & Stabilization Strategy

To make ToolBridge reliable, production-hardened, and beginner-friendly without breaking existing working features, the following **minimal, non-destructive rebuild plan** is recommended.

### Guiding Principles
1. **Zero Monolithic Bloat:** Do not merge TermiCode and ToolBridge into a single codebase. Maintain the decoupled process boundary over HTTP and Stdio.
2. **Preserve Working Upstreams:** Retain the existing, working `FilesystemMCPServer`, `PostgresMCPServer`, and `GitHubMCPServer`.
3. **Fail-Fast Security:** Never inject keys into HTML; fail fast if keys are missing.
4. **Beginner Simplicity:** Provide a 1-click startup and automated pairing command.

---

### Phased Execution Roadmap

```mermaid
flowchart LR
    P0["Phase 0\nAudit & Baseline\n(COMPLETED)"] --> P1["Phase 1\nGovernance & Decoupling\n(COMPLETED)"]
    P1 --> P2["Phase 2\nCredential Hardening\n(COMPLETED)"]
    P2 --> P3["Phase 3\nHealth & Lifecycle\n(COMPLETED)"]
    P3 --> P4["Phase 4\nTermiCode Pairing & UX\n(1-Click Beginner Flow)"]
    P4 --> P5["Phase 5\nNetwork Transports\n(SSE & HTTP Multiplexing)"]
```

#### Phase 1: Governance & Dashboard Decoupling (Priority: High) - [COMPLETED]
- **Objective:** Eliminate the in-process execution bypass in Streamlit and route 100% of tool executions through FastAPI gateway.
- **Implemented Actions:**
  1. Deleted `invoke_inprocess_tool()` and `_record_audit_event()` from `src/toolbridge/dashboard/app.py`.
  2. Removed obsolete upstream imports (`ServerStatus`, `TransportType`, `UpstreamServerConfig`, `UserRole`, `PolicyEngine`, `SensitivityTier`, `SecretSanitizer`).
  3. Enforced pure HTTP communication: all tool invocations from the dashboard playground strictly call `POST /api/v1/tools/invoke` via `invoke_api_tool()`.
  4. Implemented connection error handling: connection failures return clean HTTP 503 synthetic responses with actionable instructions (`python -m toolbridge.api.app`).
  5. Updated Playground UI: disabled the "🚀 Invoke Tool via Gateway" button when backend is offline and rendered clear guidance.
  6. Added 7 automated integration tests in `tests/integration/test_dashboard_decoupling.py` verifying decoupled behavior, offline guardrails, 401/403 security enforcement, and SQLite audit logging through the gateway.
- **Verification Results:**
  - `pytest tests/integration/test_dashboard_decoupling.py -v`: 7 passed.
  - `pytest tests/ -q`: **216 passed** (0 regressions).
  - `ruff check src tests`: Clean (0 errors).

#### Phase 2: Credential Hardening & Secret Protection (Priority: High) - [COMPLETED]
- **Objective:** Remove hardcoded fallback credentials, prevent DOM secret injection, and secure browser-facing credential handling.
- **Implemented Actions:**
  1. Removed static fallback keys from `main()` in `src/toolbridge/api/app.py` and `src/toolbridge/dashboard/app.py`.
  2. Implemented `validate_startup_credentials()` in `src/toolbridge/api/app.py`: fails fast on application startup if required keys are missing, too short (< 32 chars), or match known insecure placeholders, without leaking secrets in logs or errors.
  3. Permanently removed `window.__TOOLBRIDGE_DEV_KEYS__` and `<script id="tb-env-keys">` DOM injection in `serve_index()` across all environments.
  4. Updated `src/toolbridge/api/static/index.html` to store keys exclusively in ephemeral `sessionStorage` (with prominent security documentation and tab-scoped lifetime); removed all persistent `localStorage` saving and aggressively purged stale keys.
  5. Strengthened `SecretSanitizer` and `AuditService` to redact ToolBridge tokens, labeled key patterns, and summary payloads in audit logs.
  6. Added 16 automated security tests in `tests/security/test_credential_hardening.py` covering fail-fast startup, missing/invalid key errors, zero DOM injection in dev and prod, secret redaction, and RBAC governance.
- **Verification Results:**
  - `pytest tests/security/test_credential_hardening.py -v`: 16 passed.
  - `pytest tests/ -q`: **232 passed** (0 regressions).
  - `ruff check src tests`: Clean (0 errors).

#### Phase 3: Health Probes & Robust Upstream Lifecycle (Priority: Medium) - [COMPLETED]
- **Objective:** Separate liveness and readiness, prevent false-positive health checks, fix database engine singleton disposal, and harden upstream worker lifecycle.
- **Implemented Actions:**
  1. Added `GET /health/live`: Fast, lightweight process probe returning HTTP 200 without touching database or upstream connections.
  2. Added `GET /health/ready`: Comprehensive readiness probe evaluating real database accessibility via `check_database_health()`, ClientManager initialization, and upstream MCP connection states. Returns HTTP 503 if required dependencies are unready; cleanly distinguishes zero configured servers (`no_servers_configured`).
  3. Preserved legacy `GET /health` for full backward compatibility.
  4. Refactored `src/toolbridge/db/session.py`: Safe database engine creation, URL switching with old engine pool disposal, explicit `dispose_engine()` / `close_engine()`, session cleanup in `finally:`, and SQLite WAL pragmas preserved.
  5. Hardened `MCPClientManager`: Clean worker termination on disconnect, duplicate task prevention on reconnect, and added safe `get_health_summary()` method that never leaks paths or secrets.
  6. Updated Streamlit Dashboard: Sidebar and Overview dynamically reflect Gateway Online/Offline, Upstream Connected/Disconnected, and Database Available/Unavailable states.
  7. Added 14 automated tests (6 unit tests in `tests/unit/test_db_lifecycle.py` and 8 integration tests in `tests/integration/test_health_probes.py`).
- **Verification Results:**
  - `pytest tests/unit/test_db_lifecycle.py -v`: 6 passed.
  - `pytest tests/integration/test_health_probes.py -v`: 8 passed.
  - `pytest tests/ -q`: **246 passed** (0 regressions).
  - `ruff check src tests`: Clean (0 errors).

#### Phase 4: Beginner-Friendly Interface & 1-Click TermiCode Pairing (Priority: High)
- **Objective:** Provide a seamless onboarding experience and automated integration with TermiCode AI.
- **Actions:**
  1. **Interactive Pairing Command:** Create `python -m toolbridge.pair --target termicode`, which automatically reads the active `TOOLBRIDGE_OPERATOR_KEY`, locates TermiCode's `.env`, and securely configures `TERMICODE_TOOLBRIDGE_API_KEY` and `TERMICODE_TOOLBRIDGE_ENABLED=true`.
  2. **1-Click Quickstart Launcher:** Provide a simple `start.bat` / `start.sh` script that:
     - Automatically generates secure 32-character keys if `.env` does not exist.
     - Launches both the FastAPI gateway and the lightweight web control center.
     - Prints a clean, beginner-friendly banner with ready-to-use URLs and curl commands.
  3. **Simplified Web Control Center:** Enhance `src/toolbridge/api/static/index.html` with a 1-click "Connect TermiCode AI" guide and quick copy buttons.

#### Phase 5: Network Transports & Dynamic Server Persistence (Priority: Future Enhancement)
- **Objective:** Enable remote MCP server integration and multi-process state synchronization.
- **Actions:**
  1. Implement `TransportType.SSE` and `TransportType.STREAMABLE_HTTP` in `MCPClientManager._run_upstream_worker()`.
  2. Persist dynamic upstream server definitions to an `upstream_servers` table in SQLite so added servers survive gateway restarts.
  3. Unify Stdio gateway and FastAPI by optionally running the downstream MCP server as an internal task inside FastAPI's lifespan.

---

## Deliverable Summary & Next Steps

- **Phase 0 (Audit & Baseline):** Completed. 209 baseline automated tests passed, git safety branch `backup-phase0-audit` created.
- **Phase 1 (Governance & Dashboard Decoupling):** Completed. In-process execution bypass removed from Streamlit, pure HTTP routing enforced through `POST /api/v1/tools/invoke`, 7 new integration tests added, full test suite passing (**216 passed**), Ruff static checks clean.
- **Phase 2 (Credential Hardening & Secret Protection):** Completed. Hardcoded fallback credentials removed from `api/app.py` and `dashboard/app.py`, fail-fast startup credential validation enforced without secret leakage, `window.__TOOLBRIDGE_DEV_KEYS__` DOM injection removed in all environments, ephemeral `sessionStorage` with security documentation implemented, secret redaction expanded, 16 new automated security tests added (**232 passed**), Ruff static checks clean.
- **Phase 3 (Health Probes & Robust Upstream Lifecycle):** Completed. Liveness (`/health/live`) and Readiness (`/health/ready`) separated, database engine lifecycle refactored with URL switching disposal and session cleanup, upstream MCP worker lifecycle hardened without duplicate tasks, dashboard health indicators integrated, 14 new automated tests added (**246 total tests passed**), Ruff static checks clean.

Per the instructions:
> **Phase 3 complete. Execution halted. Awaiting user approval before proceeding to Phase 4 (Beginner-Friendly Interface & 1-Click TermiCode Pairing).**
