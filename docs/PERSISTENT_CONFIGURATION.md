# Persistent Upstream MCP Server Configuration

## 1. Overview: What is Persistent Upstream Configuration?

In previous versions of ToolBridge, upstream Model Context Protocol (MCP) servers were configured solely in-memory upon startup. If an administrator registered a new server or changed a server's status, those changes were lost whenever the gateway process restarted.

**Phase 5A introduces persistent upstream configuration**:
- All upstream server definitions (commands, arguments, environments, timeouts, and enabled flags) are saved in the SQLite database (`toolbridge.db`) using **SQLModel**.
- When ToolBridge restarts, it queries the database, automatically restores all enabled upstream MCP server configurations, launches their subprocesses, discovers their tools, and registers them in the gateway catalog.
- If an individual server fails to start (e.g. invalid arguments or a crashing subprocess), **the gateway does not crash**; it reports the failing server accurately while keeping all healthy upstreams operational.

---

## 2. Protecting Sensitive Credentials

Upstream MCP servers often require sensitive environment variables, such as `GITHUB_PERSONAL_ACCESS_TOKEN` or database credentials. ToolBridge enforces strict secret protection:

1. **Encryption at Rest:** Sensitive environment variables matching security patterns (e.g., `token`, `password`, `key`, `secret`) are encrypted using **Fernet (AES-128-CBC with HMAC-SHA256 authenticated encryption)** before being written to SQLite.
2. **Never Exposed in Responses:** All public API endpoints (`GET /api/v1/servers`, `GET /api/v1/servers/{id}`) and dashboard views automatically mask sensitive values as `[REDACTED]`.
3. **Never Logged:** The `SecretSanitizer` engine redacts tokens and passwords from application and audit logs.
4. **Decrypted Strictly in Memory:** Decryption occurs exclusively in-memory inside the dedicated worker task when spawning the subprocess.

---

## 3. How to Register an MCP Server

### Method A: Streamlit Observability Dashboard
1. Open the ToolBridge Dashboard at `http://localhost:8501`.
2. Navigate to the **MCP Servers** tab.
3. Click on **➕ Register New Upstream Server** to expand the form:
   - **Server ID:** A unique alphanumeric identifier (e.g. `sqlite-analytics`, `filesystem-v2`). Note: double underscores (`__`) are forbidden.
   - **Display Name:** A friendly human-readable name.
   - **Executable Command:** The command to run (e.g. `python` or `/usr/bin/python3`). Must be in the allowed commands whitelist.
   - **Command Arguments:** Arguments passed to the executable (e.g. `-m, toolbridge.upstreams.filesystem.server`).
   - **Environment Variables (JSON):** Optional dictionary of environment variables.
   - **Enable immediately:** Check to activate the server upon registration.
4. Click **Register & Save Server**.

### Method B: Authenticated REST API
Send an authenticated `POST` request with your Admin API key:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/servers \
  -H "X-API-Key: $TOOLBRIDGE_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "my-custom-fs",
    "name": "Custom Filesystem MCP Server",
    "transport": "stdio",
    "command": "python",
    "args": ["-m", "toolbridge.upstreams.filesystem.server"],
    "env": {
      "FILESYSTEM_SANDBOX_ROOT": "./workspace_sandbox",
      "API_SECRET_KEY": "my_secret_token_12345"
    },
    "enabled": true,
    "timeout_seconds": 30.0
  }'
```

---

## 4. How to Enable or Disable an MCP Server

Disabling a server disconnects its subprocess worker and removes its tools from downstream AI clients, while preserving its configuration in the database for later use.

### Via the Dashboard
In the **MCP Servers** tab, locate the server card:
- Click **⏸️ Disable** to safely stop the subprocess and unregister its tools.
- Click **▶️ Enable** to turn it back on and restore its connection.

### Via the REST API (Operator or Admin Role)
- **To Enable:**
  ```bash
  curl -X POST http://127.0.0.1:8000/api/v1/servers/my-custom-fs/enable \
    -H "X-API-Key: $TOOLBRIDGE_OPERATOR_KEY"
  ```
- **To Disable:**
  ```bash
  curl -X POST http://127.0.0.1:8000/api/v1/servers/my-custom-fs/disable \
    -H "X-API-Key: $TOOLBRIDGE_OPERATOR_KEY"
  ```

---

## 5. How Automatic Restoration Works on Startup

When ToolBridge boots (either through `python -m toolbridge.api.app` or stdio gateway):

```mermaid
flowchart TD
    Start["Gateway Startup"] --> DBInit["Initialize SQLite Database (SQLModel.create_all)"]
    DBInit --> Seed["Seed Default Servers (filesystem, postgres, github) if DB is empty"]
    Seed --> Query["Query Enabled Servers from DB (enabled == True)"]
    Query --> Reg["Register Configurations in ServerRegistry"]
    Reg --> Connect["Connect MCP Client Workers in Parallel (asyncio.gather)"]
    Connect --> Discovery["Discover Tools & Register Namespaced Tools"]
    Discovery --> Ready["Gateway Ready & Health Probes 200 OK"]
```

1. **Fault Isolation:** If any server fails to initialize (e.g. network timeout or invalid module), `asyncio.gather(..., return_exceptions=True)` catches the exception, marks that specific server as `FAILED`, and continues booting all other healthy servers.
2. **Disabled Upstreams:** Servers with `"enabled": false` are registered in memory with `status: DISCONNECTED` and are **not** spawned as subprocesses.

---

## 6. Troubleshooting Connection Failures

If a server displays `⚠️ FAILED`:
1. **Check the Executable Command:** Ensure the executable command is an absolute path or in the allowed executable whitelist (`TOOLBRIDGE_ALLOWED_COMMANDS`).
2. **Review Command Arguments:** Interpreter evaluation flags (such as `-c`, `-e`, `/c`) are disallowed by the security validator to prevent arbitrary command execution.
3. **Inspect Subprocess Logs:** Check gateway standard error logs for subprocess crash messages.
4. **Retry Connection:** Click **🔄 Reconnect** in the Dashboard or call `POST /api/v1/servers/{server_id}/connect`.

---

## 7. Running the Test Suite

To run all unit, database, API, and lifecycle integration tests for persistent upstream servers:

```bash
# 1. Run database persistence unit tests
pytest tests/unit/test_persistent_servers_db.py -v

# 2. Run API governance and security tests
pytest tests/unit/test_persistent_servers_api.py -v

# 3. Run full restart and lifecycle integration tests
pytest tests/integration/test_persistent_servers_lifecycle.py -v

# 4. Run entire gateway regression suite
pytest tests -q
```
