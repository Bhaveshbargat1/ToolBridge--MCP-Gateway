# Phase 5A: Architecture Audit Report — Persistent MCP Server Configuration

**Date:** 2026-11-28  
**Author:** Lead Backend Engineer & Technical Auditor  
**Project:** ToolBridge — Enterprise MCP Gateway  
**Branch:** `phase5a-persistent-config`  
**Baseline Test Results:** 249 passed, 0 failed (Python 3.12.10, MCP SDK 2.3.0)  
**Ruff Status:** All checks passed  

---

## 1. Audit Findings & Answers to Required Questions

### 1.1 How upstream servers are currently registered
- **FastAPI Management API:** `POST /api/v1/servers` receives an `UpstreamServerConfig` Pydantic payload, validates the ID and command against security rules, and calls `await registry.register_server(config)`.
- **FastAPI Lifespan Startup:** `lifespan` in `src/toolbridge/api/app.py` checks `await registry.get_all_servers()`. If empty, it hardcodes registrations for `filesystem`, `postgres`, and `github`.
- **Stdio Gateway:** `src/toolbridge/server/gateway.py` has `configure_default_upstreams(registry)` which similarly hardcodes registering the 3 default servers into memory.

### 1.2 How configurations are stored
- **In-Memory Only:** Configurations are stored inside `ServerRegistry._servers: dict[str, UpstreamServerInfo]`.
- **Database Schema:** The existing SQLite database via SQLModel only defines `AuditLogRecord` in `src/toolbridge/models/audit.py` (table `audit_logs`). No database model currently exists for upstream server configurations.

### 1.3 Whether configurations survive application restarts
- **No:** When ToolBridge restarts, `ServerRegistry` re-initializes with empty dictionaries. All dynamically registered upstream servers and runtime adjustments (e.g., timeouts, arguments) are completely wiped.

### 1.4 How subprocesses are started and stopped
- **Spawning:** `MCPClientManager.connect_server(server_id)` creates a dedicated asyncio Task `_run_upstream_worker(...)` owning an `mcp.client.stdio.stdio_client` and `ClientSession`.
- **Worker Isolation:** The cancel scopes are strictly held within the worker task to prevent cross-task cancel errors in anyio.
- **Teardown:** `MCPClientManager.disconnect_server(server_id)` triggers `worker.stop_event.set()` and waits for the worker task to exit cleanly. On gateway shutdown, `manager.disconnect_all()` cleanly terminates all active workers.

### 1.5 How discovered tools are registered
- Upon successful `session.initialize()`, `ToolDiscoveryEngine.discover_tools(session, server_id)` queries upstream tools.
- Each tool is converted to a `NamespacedTool` prefixed with `{server_id}__{tool.name}`.
- Tools are placed in `ServerRegistry._tools[namespaced_name]` and tracked per server in `ServerRegistry._server_tools[server_id]`.

### 1.6 Consistency between FastAPI and Stdio
- Currently, both FastAPI and Stdio instantiate independent `ServerRegistry` and `MCPClientManager` instances and manually call default registration routines.
- By introducing a persistent database store, both entry points can load the same single source of truth for enabled servers.

### 1.7 Gateway Governance & Security Bypasses
- Existing `POST /api/v1/servers` enforces `UserRole.ADMIN`, checks `TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS`, verifies `config.id` (disallowing `__` and enforcing regex `^[a-zA-Z0-9_-]{1,64}$`), rejects shell metacharacters, and checks allowed executable paths.
- Missing capabilities:
  - No database persistence.
  - No `GET /api/v1/servers/{server_id}` endpoint.
  - No `PUT/PATCH /api/v1/servers/{server_id}` endpoint.
  - No explicit `POST /api/v1/servers/{server_id}/enable` and `disable` endpoints.
  - No persistent secret protection for sensitive environment variables/tokens passed to upstream servers.
  - In the Streamlit dashboard, there is no UI to configure persistent servers or toggle their enabled state via API.

---

## 2. Target Design for Phase 5A

1. **SQLModel Model:** Create `UpstreamServerEntity` in `src/toolbridge/models/server.py` (or `upstream.py`) with:
   - `id: str` (Primary Key, e.g. "filesystem")
   - `name: str` (Display name)
   - `transport_type: str` (Restricted to implemented transports, default "stdio")
   - `command: Optional[str]`
   - `arguments_json: str` (JSON list of strings)
   - `env_json: str` (JSON dict of environment variables, with sensitive values masked/encrypted)
   - `endpoint: Optional[str]` (URL for future transports)
   - `enabled: bool` (Default True)
   - `timeout_seconds: float` (Default 30.0)
   - `created_at: datetime`
   - `updated_at: datetime`
2. **Persistence Service / Repository:** Create `ServerConfigService` or adapt `ServerRegistry` to sync with the database via `AsyncSession`.
3. **API Endpoints:**
   - `GET /api/v1/servers` (Lists all servers, non-sensitive)
   - `GET /api/v1/servers/{server_id}` (Retrieves single server, non-sensitive)
   - `POST /api/v1/servers` (Registers server, writes to DB, audits action)
   - `PUT /api/v1/servers/{server_id}` (Updates server in DB, audits action)
   - `POST /api/v1/servers/{server_id}/enable` (Enables in DB and connects, audits action)
   - `POST /api/v1/servers/{server_id}/disable` (Disables in DB and disconnects, audits action)
   - `DELETE /api/v1/servers/{server_id}` (Removes from DB, stops process, clears tools, audits action)
4. **Startup Restoration:**
   - In `lifespan`: Initialize DB -> Seed default servers if DB is empty -> Load all enabled servers from DB -> Load into registry -> Connect all enabled servers -> Update health.
   - Fault Tolerance: If an individual upstream server fails on startup (e.g., misconfigured or crashed), log a sanitized failure, mark as `FAILED` in registry, and continue starting other healthy servers without crashing the gateway.
5. **Dashboard Integration:**
   - In "MCP Servers" tab of Streamlit dashboard: Display configured servers, enabled badges, connection status, an "Add Server" form, Enable/Disable toggles, and Remove server button (with confirmation).
6. **Backward Compatibility:**
   - Zero breaking changes to `UpstreamServerConfig` pydantic model, `POST /api/v1/tools/invoke`, `ServerStatus`, audit logs, or health probes.
