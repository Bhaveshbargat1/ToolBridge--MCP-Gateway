# ToolBridge: Current Architecture & Request Topology

**Document Status:** Current Architecture Specification  
**System Version:** 0.1.0  
**Environment:** Python 3.12 / MCP SDK v2.3.0 / FastAPI 0.162 / Streamlit 1.67 / SQLModel 0.0.48

---

## 1. High-Level Architectural Overview

ToolBridge operates as a **two-sided Model Context Protocol (MCP) reverse proxy and governance gateway**. It fulfills two distinct protocol roles simultaneously:
1. **Downstream MCP Server:** Exposes an aggregated, namespaced tool catalog to downstream AI applications (such as Claude Desktop, TermiCode AI, or custom LLM agents) over standard I/O (`stdio`).
2. **Upstream MCP Client:** Manages process lifecycles and JSON-RPC communication sessions with multiple independent upstream tool servers (Filesystem, PostgreSQL, GitHub) over `stdio`.

In addition to its protocol gateway duties, ToolBridge hosts an HTTP Management Control Plane (FastAPI) and an Observability Dashboard (Streamlit).

```mermaid
flowchart TD
    subgraph DownstreamClients ["Downstream AI Clients"]
        Claude["Claude Desktop / Custom Agent"]
        TermiCode["TermiCode AI"]
        CurlClient["Admin / Operator API Client"]
    end

    subgraph ProcessBoundary_Gateway ["Process 1: ToolBridge Downstream Gateway (stdio)"]
        StdioEntry["mcp.server.stdio.stdio_server"]
        LowLevelServer["mcp.server.lowlevel.Server"]
        GatewayStdioRole["TOOLBRIDGE_STDIO_ROLE (default: readonly)"]
        GatewayRouter["ToolRouter (Cached JSONSchema)"]
        GatewayRegistry["ServerRegistry (In-Memory)"]
        GatewayManager["MCPClientManager (Async Tasks)"]
    end

    subgraph ProcessBoundary_API ["Process 2: FastAPI Management Service (Uvicorn)"]
        APIEntry["FastAPI Application Factory (lifespan)"]
        AuthMiddleware["Constant-Time API Key Auth (hmac.compare_digest)"]
        RateLimiter["SlidingWindowRateLimiter (In-Memory)"]
        PolicyEngine["PolicyEngine (RBAC + Sensitivity Tiers)"]
        APIRouter["ToolRouter (Cached JSONSchema)"]
        APIRegistry["ServerRegistry (In-Memory)"]
        APIManager["MCPClientManager (Async Tasks)"]
        StaticUI["Static Web UI (/static, /)"]
    end

    subgraph ProcessBoundary_Dashboard ["Process 3: Streamlit Observability Dashboard"]
        StreamlitUI["Streamlit 6-Tab Operations Cockpit"]
        APIClient["HTTP Client (requests / invoke_api_tool)"]
        InProcessBypass["In-Process Fallback Dispatcher (invoke_inprocess_tool)"]
    end

    subgraph ProcessBoundary_Upstreams ["Upstream MCP Server Subprocesses (stdio)"]
        FS_Server["Filesystem MCP Server (FilesystemGuard Jail)"]
        PG_Server["PostgreSQL MCP Server (AST SQLSecurityGuard)"]
        GH_Server["GitHub MCP Server (REST API v3)"]
    end

    subgraph PersistenceLayer ["Persistence Layer"]
        SQLiteDB[("SQLite Database (toolbridge.db - WAL Mode)")]
        AuditLog["AuditLogRecord (SQLModel)"]
    end

    %% Downstream connections
    Claude -->|"JSON-RPC / stdio"| StdioEntry
    TermiCode -->|"JSON-RPC / stdio"| StdioEntry
    CurlClient -->|"HTTP / REST (X-API-Key)"| APIEntry

    %% Gateway internal flow
    StdioEntry --> LowLevelServer
    LowLevelServer --> GatewayStdioRole
    GatewayStdioRole --> GatewayRouter
    GatewayRouter --> GatewayManager
    GatewayManager --> GatewayRegistry

    %% API internal flow
    APIEntry --> AuthMiddleware
    AuthMiddleware --> RateLimiter
    RateLimiter --> PolicyEngine
    PolicyEngine --> APIRouter
    APIRouter --> APIManager
    APIManager --> APIRegistry
    APIEntry --> StaticUI
    APIEntry --> AuditLog
    AuditLog --> SQLiteDB

    %% Dashboard connections
    StreamlitUI --> APIClient
    APIClient -->|"HTTP API"| APIEntry
    StreamlitUI -.->|"Fallback Bypass"| InProcessBypass
    InProcessBypass -.->|"Direct Async Call"| FS_Server
    InProcessBypass -.->|"Direct Async Call"| PG_Server
    InProcessBypass -.->|"Direct Async Call"| GH_Server
    StreamlitUI -->|"Direct Async DB Access"| SQLiteDB

    %% Manager to Subprocesses
    GatewayManager -->|"stdio pipe"| FS_Server
    GatewayManager -->|"stdio pipe"| PG_Server
    GatewayManager -->|"stdio pipe"| GH_Server

    APIManager -->|"stdio pipe"| FS_Server
    APIManager -->|"stdio pipe"| PG_Server
    APIManager -->|"stdio pipe"| GH_Server
```

---

## 2. End-to-End Request Lifecycles

### 2.1 Downstream MCP Request Path (`server/gateway.py`)

This path serves AI agents connecting directly over standard I/O:

```text
[Downstream AI Agent]
       │
       ▼  (1) JSON-RPC 2.0 message via standard input (stdin)
[mcp.server.stdio.stdio_server]
       │
       ▼  (2) Low-level MCP Server dispatcher
[ToolBridgeGatewayServer]
       │
       ├─► tools/list: Reads all tools from ServerRegistry, paginates via cursor (50/page).
       │
       └─► tools/call: Intercepts tool invocation
             │
             ▼  (3) Role Authorization Check
       [PolicyEngine.is_authorized(TOOLBRIDGE_STDIO_ROLE, tool_name)]
             │
             ├── If unauthorized ──► Returns CallToolResult(is_error=True, "Policy Authorization Denied")
             │
             ▼  (4) Dispatch & Validation
       [ToolRouter.dispatch(tool_name, arguments)]
             │
             ▼  (5) Pre-flight JSONSchema Validation
       [jsonschema.validate(arguments, tool.input_schema)]
             │
             ├── If invalid ──► Returns CallToolResult(is_error=True, "Schema Validation Error")
             │
             ▼  (6) Upstream Proxy Execution
       [MCPClientManager.call_tool(tool_name, arguments)]
             │
             ▼  (7) Upstream Task Execution
       [Worker ClientSession.call_tool(original_name, arguments)]
             │
             ▼  (8) Returns typed CallToolResult over standard output (stdout)
[Downstream AI Agent]
```

### 2.2 Management API REST Request Path (`api/app.py` & `api/routes/tools.py`)

This path serves HTTP clients, web dashboards, and automation scripts:

```text
[HTTP Client / Frontend]
       │
       ▼  (1) POST /api/v1/tools/invoke with X-API-Key or Bearer token
[FastAPI Request Logging Middleware]
       │
       ▼  (2) Constant-Time Authentication (api/auth.py)
[get_current_user]
       │  Compares candidate key using hmac.compare_digest across ADMIN, OPERATOR, READONLY
       │  Rejects weak/placeholder keys; returns 401 Unauthorized if invalid.
       │
       ▼  (3) Rate Limiter Check (security/rate_limiter.py)
[SlidingWindowRateLimiter.check_rate_limit(caller_id)]
       │  Evicts timestamps older than 60s; raises 429 Too Many Requests if > 60 req/min.
       │
       ▼  (4) Tool Existence & Resolution
[ServerRegistry.get_tool(tool_name)]
       │  Resolves namespaced tool (e.g. 'filesystem__read_file'); returns 404 if not found.
       │
       ▼  (5) Fine-Grained RBAC & Sensitivity Check (security/policy.py)
[PolicyEngine.is_authorized(user.role, tool_name)]
       │  - ADMIN: Permitted for all tools.
       │  - OPERATOR: Permitted for SAFE and SENSITIVE tools.
       │  - READONLY: Permitted ONLY for SAFE tools.
       │  If unauthorized: logs audit event as UNAUTHORIZED, raises HTTP 403 Forbidden.
       │
       ▼  (6) Execution & Timing
[ToolRouter.dispatch(tool_name, arguments, tool=tool)]
       │  Performs cached JSONSchema validation; forwards to MCPClientManager.
       │
       ▼  (7) Audit Event Persistence (security/audit_service.py)
[AuditService.record_event(session, caller_id, tool_name, status, duration_ms, summary)]
       │  Scrubs credentials/tokens via SecretSanitizer; writes record to SQLite/Postgres.
       │
       ▼  (8) HTTP 200 Response
{"status": "success", "tool_name": "...", "duration_ms": 12.4, "result": "..."}
```

### 2.3 Dashboard Execution Dual Modes (`dashboard/app.py`)

The Streamlit dashboard exhibits two distinct execution modes:

1. **Standard Mode (API Proxy):** Calls the FastAPI backend via `invoke_api_tool()` -> `POST /api/v1/tools/invoke`. All authentication, rate limiting, schema validation, and audit recording happen within the FastAPI service.
2. **Fallback Mode (In-Process Bypass):** If `health_data` cannot be fetched from the API backend (e.g., API is offline or URL is wrong), the dashboard falls back to `invoke_inprocess_tool()`. This function:
   - Does **not** communicate with the gateway router.
   - Manually instantiates upstream server classes (`FilesystemMCPServer`, `PostgresMCPServer`, `GitHubMCPServer`) in-process.
   - Skips JSONSchema validation.
   - Writes directly to the SQLite database via `_record_audit_event()`.

---

## 3. Process Topology & Concurrency Model

A critical architectural reality of the current implementation is its **multi-process topology**:

| Process Name | Entrypoint | Transport / Interface | Memory / Registry Scope |
| :--- | :--- | :--- | :--- |
| **Downstream Gateway** | `python -m toolbridge.server.gateway` | `stdio` (stdin/stdout) | Independent `ServerRegistry`, spawns its own upstream subprocesses. |
| **Management API** | `python -m toolbridge.api.app` (Uvicorn) | HTTP (`0.0.0.0:8000`) | Independent `ServerRegistry`, spawns its own upstream subprocesses. |
| **Streamlit Dashboard** | `streamlit run src/.../dashboard/app.py` | HTTP (`0.0.0.0:8501`) | Client process; executes via HTTP API or local in-process fallback. |
| **Upstream Subprocesses** | Launched by `MCPClientManager` | `stdio` pipes | Subprocesses running `toolbridge.upstreams.*`. |

### Important Architectural Consequence:
The Downstream MCP Gateway and the FastAPI Management API **do not share in-memory state**. If a new upstream server is registered dynamically via the FastAPI REST endpoint (`POST /api/v1/servers`), that server is added to the **API process's** registry, but the **Gateway stdio process** remains unaware of it unless explicitly restarted.

---

## 4. Defense-in-Depth Security Architecture

ToolBridge implements 6 distinct layers of defense-in-depth:

```text
Layer 1: Network & Protocol Isolation
         - Subprocess stdin/stdout streams isolated via OS pipes.
         - Subprocess environment scrubbing (only safe environment variables passed).

Layer 2: Constant-Time Authentication & Key Policy
         - Enforces minimum 32-character keys; rejects known placeholder keys.
         - hmac.compare_digest avoids timing side-channel attacks.

Layer 3: Hierarchical RBAC & Sensitivity Classification
         - 3-tier roles: ADMIN > OPERATOR > READONLY.
         - 2-tier sensitivity: SAFE (read-only) vs SENSITIVE (mutating).
         - Optional environment-driven JSON allowlists (TOOLBRIDGE_ROLE_ALLOWLIST).

Layer 4: Pre-Flight Schema Validation
         - ToolRouter compiles and caches jsonschema validators.
         - Rejects malformed arguments before dispatching to upstream servers.

Layer 5: Domain-Specific Application Guards
         - FilesystemGuard: Canonical path resolution (.resolve()), null-byte rejection,
           Windows reserved device name blocking, 5MB file-size caps, symlink escape checks.
         - SQLSecurityGuard: Unicode NFKC normalization, AST statement-type validation,
           keyword blocklisting (DROP, ALTER, TRUNCATE, INSERT, UPDATE, PRAGMA), 
           single-statement enforcement, max 500-row limits.

Layer 6: Persistence-Level Controls & Audit Sanitization
         - PostgreSQL Backend: SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY,
           SET statement_timeout = 10000, DISCARD ALL.
         - SecretSanitizer: Regex redaction of tokens (Bearer, GitHub PAT, sk-*, AKIA*, DSN passwords)
           before writing events to AuditLogRecord.
```

---

## 5. Persistence & State Storage Model

ToolBridge distinguishes between **ephemeral runtime state** and **durable audit persistence**:

### Ephemeral State (In-Memory)
- `ServerRegistry`: Stores discovered tool schemas, server connection statuses (`CONNECTED`, `CONNECTING`, `FAILED`, `DISCONNECTED`), and upstream configuration objects. Re-discovered on every process start.
- `SlidingWindowRateLimiter`: In-memory `collections.deque` mapping caller IDs to execution timestamps. Evicted every 30 seconds.
- `AssistantService._pending_actions`: In-memory dictionary holding human-approval action proposals with a 15-minute TTL.

### Durable Persistence (SQLite / PostgreSQL)
- **Tables (SQLModel):**
  - `audit_logs`: Records every tool execution attempt, caller role, execution duration, and sanitized result summary.
- **SQLite Engine (`db/session.py`):**
  - WAL mode enabled (`PRAGMA journal_mode=WAL;`).
  - Busy timeout set to 5000ms (`PRAGMA busy_timeout=5000;`) to prevent database lock contention under concurrent async writers.
