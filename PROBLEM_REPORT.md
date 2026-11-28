# ToolBridge: Comprehensive Problem Report & Technical Defect Analysis

**Report Date:** November 2026  
**Target:** ToolBridge MCP Gateway (`src/toolbridge/`)  
**Severity Scale:**
- **P0 / P1:** Critical security vulnerabilities, architectural violations, or data integrity risks.
- **P2:** Scalability limitations, design anti-patterns, or maintainability bottlenecks.

---

## 1. High-Priority Defects (P0 / P1)

### Issue P1-1: In-Process Execution Bypass in Streamlit Dashboard
- **File & Lines:** `src/toolbridge/dashboard/app.py:320-357`, `888-891`
- **Root Cause:**
  When the Streamlit dashboard detects that `health_data` is unavailable (e.g., when the FastAPI backend is starting up, unreachable, or configured with an incorrect URL), line 891 invokes `invoke_inprocess_tool()` instead of reporting an error. 
  Inside `invoke_inprocess_tool()`, lines 320-357 directly instantiate the upstream server classes:
  ```python
  if server_id == "filesystem":
      from toolbridge.upstreams.filesystem.server import FilesystemMCPServer
      server = FilesystemMCPServer()
      if orig_name == "list_directory":
          return await server.tool_list_directory(arguments)
  ```
- **Security & Architectural Impact:**
  1. **Bypasses Gateway Governance:** Skips the `ToolRouter`, bypassing pre-flight `jsonschema` validation and rate limiting.
  2. **Hardcoded Dispatch Anti-Pattern:** Only handles the 3 built-in servers (`filesystem`, `postgres`, `github`). Any custom upstream registered at runtime causes an immediate `ValueError: Unknown tool or server`.
  3. **Concurrency Hazard:** Calls `asyncio.run(_execute())` synchronously from inside Streamlit's execution thread, which can collide with active running event loops.
- **Remediation:** Remove `invoke_inprocess_tool` completely. The dashboard must strictly act as an HTTP client to the FastAPI management service. If the API is unreachable, display a clear connection error state.

---

### Issue P1-2: Hardcoded Default Credentials Fallback in API CLI Entrypoint
- **File & Lines:** `src/toolbridge/api/app.py:234-237`
- **Root Cause:**
  Inside the `main()` entrypoint of the FastAPI service:
  ```python
  if not os.environ.get("TOOLBRIDGE_ADMIN_KEY"):
      os.environ.setdefault("TOOLBRIDGE_ADMIN_KEY", "toolbridge_admin_sec_token_9999_key_prod_v1")
      os.environ.setdefault("TOOLBRIDGE_OPERATOR_KEY", "toolbridge_operator_sec_token_8888_prod_v1")
      os.environ.setdefault("TOOLBRIDGE_READONLY_KEY", "toolbridge_readonly_sec_token_7777_prod_v1")
  ```
- **Security & Operational Impact:**
  If a developer or operator runs `python -m toolbridge.api.app` without setting environment variables, the server starts up listening on `0.0.0.0` or `127.0.0.1` with well-known static secrets committed to version control. This contradicts `api/auth.py`, which strictly asserts that keys must not match known static patterns.
- **Remediation:** Remove fallback keys from `main()`. If keys are not present in the environment, the server must fail fast during startup with an actionable error message (`ValueError: All role keys must be defined`).

---

### Issue P1-3: Active API Key Injection into Client DOM in Non-Production Mode
- **File & Lines:** `src/toolbridge/api/app.py:198-216`
- **Root Cause:**
  When serving the static single-page application at `GET /`, the application inspects `TOOLBRIDGE_ENVIRONMENT`. If it is not `"production"`, lines 203-211 inject active secrets into the raw HTML:
  ```python
  dev_script = (
      f'<script id="tb-env-keys">\n'
      f'  window.__TOOLBRIDGE_DEV_KEYS__ = {{\n'
      f'    admin: "{admin_k}",\n'
      f'    operator: "{oper_k}",\n'
      f'    readonly: "{ro_k}"\n'
      f'  }};\n'
      f'</script>\n'
  )
  content = content.replace("</head>", f"{dev_script}</head>", 1)
  ```
- **Security & Operational Impact:**
  If `TOOLBRIDGE_ENVIRONMENT` is accidentally left unset or set to `staging` or `test` on a publicly exposed host, all administrative, operator, and read-only keys are broadcast to any browser visiting the root endpoint.
- **Remediation:** Never inject administrative secrets into frontend HTML assets regardless of environment. The web frontend should require the user to input their API key into an interactive login input field stored in browser session storage.

---

### Issue P1-4: Process-Local State Desynchronization across Gateway, API, and Dashboard
- **File & Lines:** `src/toolbridge/server/gateway.py:164-190`, `src/toolbridge/api/app.py:39-68`
- **Root Cause:**
  Both `server/gateway.py` (downstream MCP stdio server) and `api/app.py` (FastAPI HTTP management server) instantiate their own distinct `ServerRegistry` and `MCPClientManager` instances.
- **Security & Operational Impact:**
  - When an admin registers a new upstream server via `POST /api/v1/servers`, that server is registered **only in the FastAPI process**. The downstream MCP gateway serving AI clients (e.g. Claude) knows nothing about it.
  - Runtime statuses (e.g., server degraded, connection failures) observed in the stdio gateway are not visible in the FastAPI health endpoint or Streamlit dashboard.
- **Remediation:** Clearly document that the current version runs as single-process silos. In the roadmap, unify process state by running the downstream MCP server as an internal task inside the FastAPI lifespan, or coordinate state via a shared registry backend.

---

### Issue P1-5: Health Check Masking Upstream Disconnections
- **File & Lines:** `src/toolbridge/api/routes/health.py:26-35`
- **Root Cause:**
  The `/health` endpoint counts connected servers, but returns HTTP 200 and `"status": "healthy"` unconditionally:
  ```python
  connected_count = sum(1 for s in servers if s.status == ServerStatus.CONNECTED)
  return {
      "status": "healthy",
      "ok": True,
      ...
      "connected_servers": connected_count,
  }
  ```
- **Operational Impact:**
  If all 3 upstream servers fail to start (e.g., missing dependencies or sandbox permission errors), cloud load balancers (like Render or AWS ALB) will still consider the service 100% healthy, even though all downstream tool calls will fail.
- **Remediation:** Separate `/health/live` (process is responsive) from `/health/ready` (at least one upstream server is connected and database is reachable; returns HTTP 503 if not ready).

---

### Issue P1-6: Unsafe Synchronous `asyncio.run` in `configure_default_upstreams`
- **File & Lines:** `src/toolbridge/server/gateway.py:135, 145, 156`
- **Root Cause:**
  `configure_default_upstreams()` is a synchronous function that executes:
  ```python
  asyncio.run(registry.register_server(fs_config))
  ```
- **Operational Impact:**
  If this helper is called from within an existing event loop (such as inside a test fixture, FastAPI lifecycle hook, or Jupyter environment), it immediately crashes with:
  `RuntimeError: asyncio.run() cannot be called from a running event loop`.
- **Remediation:** Make `configure_default_upstreams` an `async` coroutine (`async def configure_default_upstreams(...)`) and use `await registry.register_server(...)`.

---

## 2. Medium-Priority Defects & Technical Debt (P2)

### Issue P2-1: Global Database Engine Singleton Ignores URL Parameter
- **File & Lines:** `src/toolbridge/db/session.py:31-55`
- **Root Cause:**
  `get_engine(db_url: str | None = None)` checks if global `_engine` is `None`. Once initialized on the first call, all subsequent calls returning `_engine` completely ignore any new `db_url` passed by the caller.
- **Impact:** Impedes unit tests from providing temporary `:memory:` or test-specific SQLite databases, causing test fixtures to unintentionally share state with production databases.
- **Remediation:** Store engines in a dictionary keyed by database URL (`dict[str, AsyncEngine]`), or allow explicit disposal via `close_engine()`.

---

### Issue P2-2: In-Memory Sliding Window Rate Limiter Cannot Scale Horizontally
- **File & Lines:** `src/toolbridge/security/rate_limiter.py:22-62`
- **Root Cause:**
  `SlidingWindowRateLimiter` stores execution timestamps inside an in-process dictionary (`self._history: dict[str, deque[float]]`).
- **Impact:** If ToolBridge is scaled to multiple Uvicorn workers or container replicas behind a load balancer, each instance enforces its own independent 60-request/minute limit. A client can make `60 * N` requests without triggering rate limits. Furthermore, container restarts wipe rate limit history instantly.
- **Remediation:** Implement a Redis-backed sliding-window rate limiter using sorted sets (`ZADD` / `ZREMRANGEBYSCORE`) for distributed deployments.

---

### Issue P2-3: Ephemeral SQLite Storage on Render Deployments
- **File & Lines:** `render.yaml:14-17`, `Dockerfile:30-32`
- **Root Cause:**
  `render.yaml` declares a starter disk for `toolbridge-gateway`, but the Streamlit dashboard service has no disk mount. If deployed on Render free tier (which does not support persistent disks), the SQLite database (`/app/data/toolbridge.db`) is completely wiped upon container restart or deployment rollouts.
- **Impact:** All execution audit logs and dynamically registered servers are lost whenever Render restarts the container.
- **Remediation:** Use external managed PostgreSQL (`asyncpg`) for audit persistence in cloud deployments.

---

### Issue P2-4: Stack Trace / Internal Path Leaks in Tool Execution Errors
- **File & Lines:** `src/toolbridge/server/gateway.py:119`, `src/toolbridge/router/dispatcher.py:100`
- **Root Cause:**
  On caught exceptions, the router returns raw exception strings directly to downstream clients:
  ```python
  return CallToolResult(
      content=[TextContent(type="text", text=f"Gateway Invocation Error on '{namespaced_tool_name}': {e}")],
      is_error=True,
  )
  ```
- **Impact:** If an unhandled exception occurs in an upstream server (e.g. database connection error or filesystem permission error), internal filesystem paths, usernames, or database hostnames are exposed to the downstream LLM.
- **Remediation:** Pass error messages through `SecretSanitizer.sanitize()` and redact file paths before returning them in `CallToolResult`.

---

## 3. What Can and Cannot Be Claimed to an Interviewer

### ✅ What You CAN Honestly Claim
1. **Official MCP Protocol Conformance:** "I implemented a low-level MCP server and client using official MCP Python SDK v2.3.0, supporting JSON-RPC over stdio, tools/list cursor pagination, and tools/list_changed notifications."
2. **Conquering Async Cancellation Bugs:** "I designed a dedicated asyncio task-per-upstream worker architecture to prevent AnyIO cancel scope leaks across coroutines."
3. **Application-Level Defense-in-Depth:** "I built an AST-based SQL query guard using `sqlparse` and Unicode normalization to strictly enforce single-statement read-only queries, backed by database-level read-only transactions."
4. **Filesystem Jail:** "I enforced filesystem containment using canonical path resolution, null-byte checks, Windows device name blocking, and symlink escape validation."
5. **Constant-Time Cryptographic Auth:** "I implemented API key authentication comparing keys in constant time with `hmac.compare_digest` to prevent timing attacks, with minimum 32-character key validation."
6. **Robust Test Suite:** "The system is backed by 209 automated unit, integration, and security tests."

### ❌ What You CANNOT Claim (Do Not Exaggerate)
1. **DO NOT claim it is "enterprise production-ready multi-tenant":** The rate limiter and registry are strictly in-memory per process; there is no distributed state or tenant isolation.
2. **DO NOT claim it has "hardware / container sandboxing":** The filesystem and SQL guards are application-level checks in Python; they do not replace Linux cgroups, namespaces, or Docker containers.
3. **DO NOT claim the dashboard and API share live state:** They are distinct processes running separate upstream subprocesses.
4. **DO NOT claim database persistence is production-grade:** It runs on local SQLite with WAL mode by default; without persistent volume attachments on cloud providers, audit trails are ephemeral.
