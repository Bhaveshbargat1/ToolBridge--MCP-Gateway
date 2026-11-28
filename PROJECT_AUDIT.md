# ToolBridge Technical Audit & System Assessment

**Audit Target:** ToolBridge — Enterprise Model Context Protocol (MCP) Gateway  
**Repository Location:** `D:\Personal Projects\Toolbridge - mcp gateway`  
**Audit Date:** November 2026  
**Auditor:** DeepMind Engineering Assessment  
**Source Code Status:** Strictly Preserved (Zero source code modified, deleted, or rewritten)

---

## 1. Executive Assessment

ToolBridge is a sophisticated, functioning Model Context Protocol (MCP) gateway and reverse proxy built in Python 3.12. It solves a fundamental problem in agentic AI architecture: **how to securely aggregate, isolate, govern, and observe heterogeneous MCP tool servers (e.g., Filesystem, PostgreSQL, GitHub) behind a unified, policy-enforced interface for downstream AI clients.**

The codebase spans **6,872 lines of production Python** and **3,816 lines of automated tests**. In test execution, the suite demonstrates **209 passing tests in 122.63 seconds** with **100% lint compliance via Ruff**.

### Honest Verdict
ToolBridge is **not** a trivial wrapper or toy demo. It demonstrates advanced systems engineering, including:
- Low-level MCP JSON-RPC protocol handling over standard I/O (`stdio`).
- A dedicated task-ownership pattern solving AnyIO cancellation scope leaks across async tasks.
- Defense-in-depth security guards (AST-based SQL parsing via `sqlparse` paired with database-level read-only transactions, and strict filesystem jail containment).
- High-performance in-memory sliding-window rate limiting.
- Dual-role authentication comparing API keys in constant time (`hmac.compare_digest`).

However, **it is currently an advanced engineering prototype rather than a production-hardened multi-tenant gateway**. Several significant architectural inconsistencies and security gaps exist:
1. **In-Process Execution Bypass in the Dashboard:** The Streamlit dashboard contains an in-process fallback path that completely bypasses the gateway router, rate limiter, and schema validation by directly instantiating upstream server classes.
2. **Process-Local State Desynchronization:** The downstream MCP Stdio gateway, the FastAPI management API, and the Streamlit dashboard run as independent OS processes. They maintain separate in-memory `ServerRegistry` instances and do not share upstream client sessions or runtime connection states.
3. **Insecure Key Fallback & Dev Script Injection:** The API CLI entrypoint injects fixed default keys if environment variables are absent, and the static HTML frontend injects active API keys into the client DOM when not in production.
4. **Health Check Masking:** The `/health` endpoint reports `"healthy"` (HTTP 200) even when zero upstream servers are connected.
5. **Database Engine Singleton Limitations:** `db/session.py` caches the database engine globally and silently ignores alternative database URLs on subsequent invocations.

---

## 2. Repository Inventory & Code Metrics

### Source Code Distribution (`src/toolbridge/`)
The core implementation consists of 50 Python files totaling 6,872 lines:

| Subsystem / Package | Module Path | Files | Line Count | Primary Technical Responsibilities |
| :--- | :--- | :---: | :---: | :--- |
| **Upstreams** | `src/toolbridge/upstreams/` | 10 | 1,741 | Filesystem MCP server (617 lines), PostgreSQL server & dual backends (711 lines), GitHub REST MCP client (321 lines). |
| **Dashboard** | `src/toolbridge/dashboard/` | 3 | 1,465 | Streamlit management control plane (1,263 lines), audit log seeder (198 lines). |
| **Management API** | `src/toolbridge/api/` | 9 | 1,008 | FastAPI app factory, lifespan, CORS, constant-time auth, routes (health, tools, servers, audit, assistant). |
| **Security & Guards** | `src/toolbridge/security/` | 8 | 711 | AST SQL query guard, Filesystem sandbox jail, Sliding-window rate limiter, Secret sanitizer regex engine, RBAC policy. |
| **AI Assistant** | `src/toolbridge/assistant/` | 4 | 710 | Operational assistant service, XML prompt context builder, injection defense, deterministic offline engine, LLM provider. |
| **MCP Client Subsystem** | `src/toolbridge/client/` | 4 | 520 | `MCPClientManager` (worker task-per-server lifecycle), `ServerRegistry`, `ToolDiscoveryEngine`. |
| **Data Models** | `src/toolbridge/models/` | 5 | 252 | Pydantic v2 & SQLModel schemas for servers, tools, audit events, and assistant actions. |
| **MCP Server Gateway** | `src/toolbridge/server/` | 2 | 241 | `ToolBridgeGatewayServer` (downstream MCP server via official SDK low-level `Server`). |
| **Router & Dispatcher** | `src/toolbridge/router/` | 2 | 106 | `ToolRouter` with cached JSONSchema validator compilation and upstream proxy dispatch. |
| **Database Persistence** | `src/toolbridge/db/` | 2 | 96 | Async SQLAlchemy engine, WAL-mode SQLite pragmas, async session generator. |
| **Package Root** | `src/toolbridge/` | 1 | 22 | Package metadata and version definition (`__version__ = "0.1.0"`). |
| **Total Production Code** | | **50** | **6,872** | |

### Automated Test Suite (`tests/`)
The test suite consists of 32 test files totaling 3,816 lines:

| Test Category | Directory Path | Test Files | Line Count | Key Scenarios Verified |
| :--- | :--- | :---: | :---: | :--- |
| **Integration Tests** | `tests/integration/` | 9 | 2,039 | Full client-manager lifecycle, downstream gateway stdio round-trips, filesystem/postgres/github servers, API routes. |
| **Security Tests** | `tests/security/` | 6 | 856 | Path traversal attacks, Windows reserved device bypasses, SQL AST injection attacks, CORS/TLS, auth timing attacks. |
| **Assistant Tests** | `tests/assistant/` | 7 | 510 | Context grounding, prompt injection rejection, deterministic fallback responses, human approval workflows. |
| **Unit Tests** | `tests/unit/` | 8 | 410 | In-memory registry, sliding-window rate limiter, regex secret sanitizer, schema validation, db sessions. |
| **Total Test Suite** | | **32** | **3,816** | **209 Passed (0 Failed, 0 Skipped, 122.63s duration)** |

---

## 3. Dependencies & Compatibility

- **Python Runtime:** Requires Python `>= 3.12`. Actively verified on Python `3.12.10`.
- **MCP Official Python SDK:** Uses `mcp==2.3.0` and `mcp-types==2.3.0`. Utilizes low-level protocol classes:
  - Client side: `mcp.client.session.ClientSession`, `mcp.client.stdio.stdio_client`, `mcp.client.stdio.StdioServerParameters`.
  - Server side: `mcp.server.lowlevel.server.Server`, `mcp.server.stdio.stdio_server`, `NotificationOptions`.
- **Web & API Framework:** `fastapi==0.162.2`, `starlette==1.10.0`, `uvicorn==0.54.0`.
- **Validation & Serialization:** `pydantic==2.14.3`, `pydantic-settings==2.16.2`, `jsonschema==4.26.0`.
- **Database & ORM:** `sqlmodel==0.0.48`, `SQLAlchemy==2.1.8`, `aiosqlite==0.22.1`, `asyncpg==0.32.0`.
- **Security & Parsing:** `sqlparse==0.6.1`, Python standard library `hmac`, `hashlib`, `pathlib`, `re`, `unicodedata`.
- **Dashboard:** `streamlit==1.67.0`, `pandas==3.1.1`.

---

## 4. Subsystem-by-Subsystem Audit Findings

### 4.1 MCP Client Manager & Upstream Task Ownership (`client/manager.py`)
- **Strengths:** 
  - Solves AnyIO's `'Attempted to exit cancel scope in a different task'` error by assigning each upstream server connection to a dedicated, long-lived asyncio task (`_run_upstream_worker`).
  - Supports automatic discovery of tools on connection and handles `ToolListChangedNotification` dynamically.
  - Implements upstream hang detection: if a server times out consecutively 3 times, it sends an MCP `CancelledNotification` and automatically recycles the connection.
- **Weaknesses:**
  - Only supports `TransportType.STDIO`. SSE / HTTP transports for upstream servers are not yet implemented.
  - Workers run as sub-processes under `sys.executable`. Subprocess environment filtering only allows a whitelist of safe environment variables (`PATH`, `USERPROFILE`, etc.), which is good, but process isolation is not sandboxed at the OS container level.

### 4.2 Downstream MCP Gateway Server (`server/gateway.py`)
- **Strengths:**
  - Standard MCP server implementation over `stdio`. Downstream AI applications (such as Claude Desktop or TermiCode) can connect seamlessly.
  - Dynamically merges and namespaces tools from all connected upstreams (e.g., `filesystem__read_file`).
  - Supports cursor pagination on `tools/list` as required by the MCP specification.
  - Enforces stdio-level role-based access control via `TOOLBRIDGE_STDIO_ROLE`.
- **Weaknesses:**
  - `configure_default_upstreams()` at line 123 calls `asyncio.run(registry.register_server(...))` inside a synchronous function. If called within an active asyncio event loop, it throws a `RuntimeError`.
  - Stdio logging must go exclusively to `sys.stderr` to prevent JSON-RPC corruption on `sys.stdout`. While line 162 sets `stream=sys.stderr`, any rogue `print()` statements in upstream modules can corrupt the protocol stream.

### 4.3 Tool Router & Dispatcher (`router/dispatcher.py`)
- **Strengths:**
  - Compiles and caches `jsonschema` validators per tool, avoiding repeated schema compilation overhead during high-throughput tool calls.
  - Clean separation: isolates schema validation from upstream network execution.
- **Weaknesses:**
  - Returns raw exception messages to the caller on unexpected errors, potentially leaking stack traces or internal paths if upstream servers throw unhandled exceptions.

### 4.4 Security Guards (`security/guards/`)
- **Filesystem Guard (`filesystem.py`):**
  - Resolves canonical paths (`.resolve()`) to prevent `../` relative traversal.
  - Explicitly rejects Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
  - Enforces maximum file size boundaries (default 5MB) on write operations.
  - Rejects symlinks pointing outside the designated sandbox root.
- **SQL Security Guard (`sql.py`):**
  - Uses `sqlparse` AST parsing to enforce single-statement `SELECT` queries.
  - Normalizes queries using Unicode NFKC normalization to defeat homoglyph bypasses.
  - Enforces strict keyword blocklists (`DROP`, `ALTER`, `TRUNCATE`, `INSERT`, `UPDATE`, `EXEC`, `PRAGMA`, `ATTACH`, `PG_SLEEP`, `LO_EXPORT`).
  - Bounded result sets (default max 500 rows).
  - Paired with database-level read-only transaction configuration (`SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`) in `PostgresBackend`.

### 4.5 Fast-Path Rate Limiter & Secret Sanitizer (`security/`)
- **Rate Limiter (`rate_limiter.py`):** High-performance sliding-window rate limiter using Python `deque` per caller ID. Periodic eviction of expired keys guarantees bounded memory. However, it is strictly **in-memory** and does not share state across multiple gateway replicas.
- **Secret Sanitizer (`sanitizer.py`):** Uses regex to scrub Bearer tokens, GitHub personal access tokens, OpenAI/Anthropic API keys (`sk-...`), AWS access keys (`AKIA...`), and database connection string passwords before logging audit events.

### 4.6 Management API (`api/`)
- **Strengths:**
  - Application factory pattern (`create_app`) with async lifespan management.
  - Constant-time API key verification using `hmac.compare_digest` with no early loop termination.
  - Hierarchical RBAC: `ADMIN` (weight 3) > `OPERATOR` (weight 2) > `READONLY` (weight 1).
- **Weaknesses:**
  - **Insecure Key Fallback:** Lines 234-237 of `api/app.py` set default development keys if `TOOLBRIDGE_ADMIN_KEY` is not present in the environment when executing `main()`.
  - **DOM Secret Exposure:** Lines 198-216 of `api/app.py` inject active admin, operator, and readonly keys into a `<script id="tb-env-keys">` tag in the served HTML whenever `TOOLBRIDGE_ENVIRONMENT != "production"`.

### 4.7 Streamlit Dashboard (`dashboard/app.py`)
- **Strengths:** Comprehensive 6-tab observability interface displaying upstream server health, tool playground, execution telemetry, and AI security copilot.
- **Weaknesses:** **Critical Architectural Violation (Lines 320-357):** When the dashboard cannot reach the FastAPI backend (or when running standalone), `invoke_inprocess_tool()` directly instantiates `FilesystemMCPServer`, `PostgresMCPServer`, and `GitHubMCPServer` in-process. This bypasses the gateway router, skips JSONSchema validation, and ignores dynamic servers registered at runtime.

---

## 5. Components to Preserve

1. **`MCPClientManager` Task Ownership Model (`client/manager.py`):** The dedicated asyncio worker task pattern for managing AnyIO cancellation scopes is technically solid and prevents subprocess leaks.
2. **`FilesystemGuard` & `SQLSecurityGuard` (`security/guards/`):** Both guards provide robust application-level validation and should be retained as core defense-in-depth components.
3. **`ToolRouter` JSONSchema Validator Cache (`router/dispatcher.py`):** Pre-compiling schema validators is an excellent performance optimization.
4. **Official MCP SDK Integration (`server/gateway.py`):** The low-level `Server` implementation conforms strictly to MCP SDK v2.3.0 and supports cursor pagination and notification options.
5. **Constant-Time Authentication Engine (`api/auth.py`):** The rejection of weak/placeholder keys and the constant-time hash comparisons prevent timing attacks.
6. **Comprehensive Automated Test Fixtures (`tests/`):** The 209 passing tests provide high confidence in existing functionality.

---

## 6. Unnecessary Complexity & Anti-Patterns

1. **Dual Execution Paths:** Maintaining both `ToolRouter.dispatch` (used by FastAPI and MCP stdio) and `invoke_inprocess_tool` (used by Streamlit) duplicates execution logic and creates security discrepancies.
2. **Dual Frontend Interfaces:** The project ships both a static HTML/JS Web Control Center (`api/static/`) and a full Streamlit application (`dashboard/app.py`). Streamlit should consume the FastAPI endpoints exclusively as an external client.
3. **Global Database Engine Singleton:** `get_engine()` in `db/session.py` maintains a module-level `_engine` that cannot be overridden or reconfigured dynamically, making database URL switching impossible after startup.
4. **Embedded AI Assistant with Dual Providers:** Embedding an LLM provider and prompt engineering inside what should be a lightweight protocol proxy introduces unnecessary dependencies and potential failure points.

---

## 7. Recommended GitHub Reference Implementations

To guide the evolution of ToolBridge toward enterprise production standards, the following open-source projects serve as industry benchmarks:

1. **[modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk)**: The authoritative reference for official MCP Python SDK patterns, SSE transports, and protocol updates.
2. **[modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers)**: Reference implementations of official MCP servers (Filesystem, PostgreSQL, GitHub, Git, Fetch).
3. **[fastapi/fastapi](https://github.com/fastapi/fastapi)**: Best practices for lifespan event management, dependency injection, and clean API routing.
4. **[encode/databases](https://github.com/encode/databases)** & **[sqlalchemy/sqlalchemy](https://github.com/sqlalchemy/sqlalchemy)**: Patterns for connection pooling, dynamic database engine recycling, and clean transaction handling.
5. **[redis/redis-py](https://github.com/redis/redis-py)**: Standard reference for implementing distributed token-bucket or sliding-window rate limiters across multi-worker deployments.
