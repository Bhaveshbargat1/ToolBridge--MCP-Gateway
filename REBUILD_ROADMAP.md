# ToolBridge: Rebuild, Hardening, and Evolution Roadmap

**Document Status:** Engineering Proposal & Execution Blueprint  
**Target:** ToolBridge MCP Gateway  
**Guiding Principle:** Evolve the working prototype into an enterprise-grade, distributed MCP gateway without breaking existing functionality or rewriting working core abstractions.

---

## 1. Guiding Architecture

```text
Downstream AI Client (Claude Desktop / TermiCode / IDE)
       │
       ▼ (Official MCP Protocol: JSON-RPC 2.0 over Stdio or SSE/HTTP)
[ToolBridge Gateway Engine]
       │
       ├─► [Layer 1: Identity & Authentication] (Constant-time token verification)
       ├─► [Layer 2: Policy & Sensitivity Gate] (Admin / Operator / Readonly RBAC)
       ├─► [Layer 3: Pre-Flight Schema Validator] (jsonschema compiled validator cache)
       ├─► [Layer 4: Application Domain Guards] (AST SQL Guard + Filesystem Jail)
       │
       ▼ (Dedicated Upstream Worker Tasks)
[MCPClientManager]
       │
       ├─► Upstream Subprocess 1: Sandboxed Filesystem MCP Server
       ├─► Upstream Subprocess 2: PostgreSQL / SQLite MCP Server
       └─► Upstream Subprocess 3: GitHub REST MCP Server
       │
       ▼ (Sanitized Telemetry & Audit Stream)
[Persistent Database & Observability] (PostgreSQL / SQLite WAL + OpenTelemetry)
       ▲
       │ (Pure HTTP REST API Calls Only)
[External Management Clients] (FastAPI Control Plane / Streamlit Dashboard)
```

---

## 2. Phased Execution Blueprint

### Phase 0 — Baseline Verification & Dependency Pinning
- **Goal:** Lock all dependencies, establish test baselines, and guarantee zero regressions before executing any structural changes.
- **Tasks:**
  1. Freeze exact dependencies in a `requirements.lock` file (`mcp==2.3.0`, `fastapi==0.162.2`, `sqlmodel==0.0.48`, `streamlit==1.67.0`).
  2. Execute the full test suite (`pytest -q`) and verify that all **209 tests pass**.
  3. Run static analysis (`ruff check src/ tests/`) and verify zero lint errors.
- **Acceptance Criteria:** Reproducible virtualenv creation from lockfile; 209 passing tests in under 130s.

---

### Phase 1 — Architectural Decoupling & Unified Tool Routing
- **Goal:** Eliminate the in-process execution bypass in Streamlit and make all tool execution route through a single, governed dispatcher.
- **Tasks:**
  1. **Deprecate `invoke_inprocess_tool()`:** Remove lines 320-357 from `src/toolbridge/dashboard/app.py`.
  2. **Enforce Pure API Client Mode in Dashboard:** Configure Streamlit to interact with ToolBridge exclusively via HTTP calls to FastAPI (`POST /api/v1/tools/invoke`).
  3. **Connection Error States:** If the FastAPI management API is unreachable, display a clean "Gateway Offline" warning banner in the Streamlit UI rather than silently falling back to in-process execution.
- **Acceptance Criteria:** Streamlit dashboard contains zero direct imports of upstream server classes (`FilesystemMCPServer`, etc.); all tool calls flow through `ToolRouter`.

---

### Phase 2 — Credential Hardening & Frontend Secret Sanitization
- **Goal:** Eliminate hardcoded credentials and prevent administrative secrets from leaking to client browsers.
- **Tasks:**
  1. **Remove Fallback Keys from CLI Entrypoint:** Delete lines 234-237 in `src/toolbridge/api/app.py`. Require that all role keys be explicitly provided via environment variables. Fail fast with a clear error if missing.
  2. **Eliminate DOM Secret Injection:** Remove lines 198-216 in `src/toolbridge/api/app.py` that inject `window.__TOOLBRIDGE_DEV_KEYS__` into the HTML `<head>`.
  3. **Interactive Frontend Authentication:** Update the static Web Control Center (`api/static/index.html`) to prompt users for their API key on first load, storing the token in `sessionStorage` rather than embedding it in server-rendered HTML.
- **Acceptance Criteria:** Zero hardcoded keys in source; no API keys present in rendered HTML source code; server fails fast if keys are missing.

---

### Phase 3 — Robust Health Probes & Upstream Lifecycle Hardening
- **Goal:** Align cloud readiness probes with actual service capabilities.
- **Tasks:**
  1. **Dual Health Endpoints:**
     - `GET /health/live`: Lightweight probe returning HTTP 200 if the FastAPI process is responsive.
     - `GET /health/ready`: Deep probe returning HTTP 200 if database is reachable and at least one enabled upstream server has status `CONNECTED`. Returns HTTP 503 Service Unavailable if all upstreams are down.
  2. **Fix Synchronous `configure_default_upstreams`:** Refactor lines 123-157 of `server/gateway.py` to be an asynchronous coroutine (`async def`) using `await registry.register_server()`, eliminating unsafe `asyncio.run()` calls.
  3. **Sanitize Downstream Error Responses:** Wrap error responses in `router/dispatcher.py` with `SecretSanitizer` to prevent file paths, stack traces, or internal hostnames from leaking to downstream AI clients.
- **Acceptance Criteria:** Kubernetes / Render health probes accurately reflect upstream degradation; `configure_default_upstreams` never throws event loop errors.

---

### Phase 4 — Persistence Refactoring & Distributed Scalability
- **Goal:** Support dynamic database switching for tests and prepare for horizontal scaling.
- **Tasks:**
  1. **Refactor Database Engine Factory:** Update `db/session.py` to support an engine registry or dependency-injected engines, allowing test fixtures to supply `:memory:` databases without polluting the global `_engine`.
  2. **Distributed Rate Limiting Specification:** Create an abstract `RateLimiter` interface with two implementations:
     - `InMemoryRateLimiter`: Current deque-based implementation (default for local development).
     - `RedisRateLimiter`: Distributed token-bucket implementation using Redis for multi-replica cloud deployments.
  3. **PostgreSQL Migration Guide:** Document cloud production setup using managed PostgreSQL for audit persistence rather than SQLite.
- **Acceptance Criteria:** Tests can spin up isolated SQLite engines concurrently; rate limiter interface is pluggable.

---

### Phase 5 — Deployment Alignment & Telemetry
- **Goal:** Ensure 100% alignment between Dockerfiles, Render blueprint, and local environments.
- **Tasks:**
  1. **Reconcile `render.yaml` & `Dockerfile`:** Decide on a single deployment strategy (standardized Docker runtime vs Python native build).
  2. **Persistent Volume Configuration:** Ensure persistent disk mounts (`/app/data`) are documented and configured for production SQLite storage, or default to external PostgreSQL.
  3. **OpenTelemetry Tracing:** Introduce distributed tracing spans across downstream request arrival, schema validation, and upstream MCP tool execution.
- **Acceptance Criteria:** Render deployment completes cleanly via Docker; persistent audit logs survive container restarts.

---

## 3. Prioritized Implementation Order

| Priority | Phase | Estimated Effort | Primary Benefit |
| :---: | :--- | :---: | :--- |
| **1** | **Phase 1: Architectural Decoupling** | 1-2 days | Eliminates in-process bypass; guarantees all tools pass through security guards. |
| **2** | **Phase 2: Credential Hardening** | 1 day | Eliminates credential leakage risks and enforces strict key generation. |
| **3** | **Phase 3: Robust Health Probes** | 1 day | Prevents traffic routing to non-functional instances; fixes event loop crashes. |
| **4** | **Phase 4: Persistence Refactoring** | 2-3 days | Cleans up test isolation and enables multi-worker scaling. |
| **5** | **Phase 5: Deployment Alignment** | 1-2 days | Guarantees durable audit persistence on cloud platforms like Render. |
