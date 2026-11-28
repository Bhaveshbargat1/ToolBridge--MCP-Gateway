# Phase 5B: Architecture Audit Report — Streamable HTTP MCP Transport

**Date:** 2026-11-28  
**Author:** Lead Backend & MCP Protocol Engineer  
**Project:** ToolBridge — Enterprise MCP Gateway  
**Branch:** `phase5b-streamable-http`  
**Installed MCP SDK:** Version 2.3.0 (`mcp==2.3.0`)  

---

## 1. SDK Audit & Streamable HTTP Client API Findings

### 1.1 Available Transport Modules
Inspection of the installed Python MCP SDK v2.3.0 reveals:
- Client Transports:
  - `mcp.client.stdio.stdio_client` (existing stdio transport)
  - `mcp.client.streamable_http.streamable_http_client` (official Streamable HTTP transport)
  - `mcp.client.streamable_http.create_mcp_http_client` (factory for configuring `httpx2.AsyncClient` with custom headers and timeouts)
- Server Implementations (for testing & gateway):
  - `mcp.server.mcpserver.MCPServer` (v2 high-level server with `streamable_http_app()`)
  - `mcp.server.lowlevel.Server` (low-level protocol server)

### 1.2 `streamable_http_client` Contract
```python
streamable_http_client(
    url: str,
    *,
    http_client: httpx2.AsyncClient | None = None,
    terminate_on_close: bool = True,
    max_sse_event_size: int | None = 1048576,
) -> AsyncGenerator[Tuple[StreamReader, StreamWriter], None]
```
- **Stream Compatibility:** Like `stdio_client`, `streamable_http_client` yields `(read_stream, write_stream)`.
- **Session Compatibility:** The stream pair plugs directly into `mcp.client.session.ClientSession(read_stream, write_stream)`.
- **Redirect Security:** The SDK enforces origin-pinned redirects; cross-origin redirects are rejected automatically, preventing cross-host credential leakage.

---

## 2. Intended Architecture Changes for Phase 5B

### 2.1 Transport Type Integration
- `TransportType.STREAMABLE_HTTP` is already declared in `src/toolbridge/models/server.py`.
- `MCPClientManager._run_upstream_worker` will now branch on `config.transport`:
  - `TransportType.STDIO`: Spawns `stdio_client(params)`.
  - `TransportType.STREAMABLE_HTTP`: Performs connection-time SSRF revalidation, sets up optional authentication headers, and connects via `streamable_http_client(config.url, http_client=http_client)`.
- All downstream tool dispatching (`ToolRouter`), RBAC (`PolicyEngine`), audit logging (`AuditService`), and client cataloging (`ServerRegistry`) remain completely unified and unchanged.

### 2.2 SSRF Protection (`src/toolbridge/security/ssrf.py`)
- Restrict endpoint URLs to `http://` and `https://`.
- DNS resolution and IP address range checks:
  - Disallow loopback (`127.0.0.0/8`, `::1`), private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`), and cloud metadata IP (`169.254.169.254`).
  - Allow local loopback endpoints only when explicitly permitted via `TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true` (for local development and testing).
- Validate both at configuration time (in REST API / DB persistence) and at connection time (in worker task) to mitigate DNS rebinding.

### 2.3 Credential Hardening & Secret Protection
- Authorization headers and tokens stored in `config.env` (e.g. `{"AUTHORIZATION": "Bearer ..."}` or `{"X-API-Key": "..."}`) are encrypted at rest using Phase 5A's Fernet engine.
- Public views and dashboard mask sensitive headers as `[REDACTED]`.

### 2.4 Dashboard & Management API
- Allow selecting `streamable_http` in the dashboard registration form and REST API.
- Support configuring endpoint URL and auth token.
- Validate inputs with clear, beginner-friendly errors.
