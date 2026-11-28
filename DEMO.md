# Portfolio Demonstration Guide: Secure Agentic Tool Execution Using an Enterprise MCP Gateway

This demonstration showcases **ToolBridge**, an Enterprise Model Context Protocol (MCP) Gateway acting as a zero-trust governance layer between autonomous AI coding agents (such as **TermiCode AI**) and sensitive upstream infrastructure (filesystems, relational databases, and developer APIs).

---

## 🎬 Executive Summary & Narrative

### The Enterprise Challenge
When autonomous AI agents (Claude, Cursor, TermiCode AI) directly execute tools against host systems, organizations face critical security exposures:
1. **Unbounded Blast Radius:** Agents with local file or database tools can read confidential host files or execute destructive SQL.
2. **Missing Access Control & Visibility:** No central RBAC, no rate limiting, and zero audit trails for compliance.
3. **SSRF & Network Probing:** Remote MCP servers can be weaponized to probe internal cloud metadata (`169.254.169.254`) or private networks via DNS rebinding.

### The Solution: ToolBridge
ToolBridge acts as a central **Control Plane & Data Plane**:
- **Multiplexes** multiple upstreams into a single namespaced catalog (`filesystem__read_file`, `postgres__execute_query`).
- **Validates** all tool parameters against strict JSON schemas and AST/path traversal security guards *before* upstream dispatch.
- **Enforces** 3-tier Role-Based Access Control (`Admin`, `Operator`, `Readonly`).
- **Defends** against SSRF, TOCTOU DNS rebinding, and IP-spoofing at the socket connection level.
- **Records** immutable audit logs in SQLite with automatic secret sanitization.

---

## 👥 Roles & Identities

| Identity / Role | API Key Header | Permitted Operations | Restricted Operations |
|---|---|---|---|
| **Security Administrator** | `X-API-Key: TOOLBRIDGE_ADMIN_KEY` | Server registration, key management, full audit inspection, all tool calls | None |
| **Agent / Operator** | `X-API-Key: TOOLBRIDGE_OPERATOR_KEY` | Safe tools, authorized filesystem writes (`filesystem__write_file`), database queries | Server configuration, key rotation |
| **Read-Only Auditor** | `X-API-Key: TOOLBRIDGE_READONLY_KEY` | Read-only inspection (`filesystem__read_file`, `postgres__list_tables`) | Any state mutation or destructive action (HTTP 403) |

---

## 🚀 Live Demonstration Walkthrough

### Step 1: Gateway Initialization & Health Verification

Start the ToolBridge Gateway and verify its dual liveness and readiness health probes:

```bash
# Start Gateway Backend on Port 8000
python -m toolbridge.api.app
```

Verify process liveness:
```bash
curl -s http://127.0.0.1:8000/health/live
```
```json
{
  "status": "alive"
}
```

Verify gateway readiness (Database accessible, MCP client manager initialized, upstreams connected):
```bash
curl -s http://127.0.0.1:8000/health/ready
```
```json
{
  "status": "ready",
  "database": "connected",
  "client_manager": "initialized",
  "upstream_servers": {
    "total": 3,
    "connected": 3,
    "failed": 0
  }
}
```

---

### Step 2: One-Click TermiCode AI Pairing

From the TermiCode AI repository, pair seamlessly with ToolBridge using the automated pairing CLI:

```bash
python -m toolbridge.pair --target termicode
```
*Output:*
```text
[OK] Discovered ToolBridge Gateway at http://127.0.0.1:8000
[OK] TermiCode AI workspace identified at D:\Personal Projects\Termicode AI
[OK] Injected operator credentials and configured .termicode/toolbridge_servers.json
[OK] Pairing Complete! TermiCode AI is now connected to ToolBridge.
```

Alternatively, configure manually via TermiCode CLI:
```bash
termicode toolbridge add-server default http://127.0.0.1:8000 --token $TOOLBRIDGE_OPERATOR_KEY
```

---

### Step 3: Tool Discovery & Collision Prevention

Query available tools through TermiCode AI:

```bash
termicode toolbridge list-tools
```
*Terminal Output:*
```text
┌─────────────────────────────────┬────────────┬────────────┬────────────────────────────────────────────────────────┐
│ Tool Name                       │ Server     │ Tier       │ Description                                            │
├─────────────────────────────────┼────────────┼────────────┼────────────────────────────────────────────────────────┤
│ filesystem__list_directory      │ filesystem │ SAFE       │ List files and subdirectories inside designated space  │
│ filesystem__read_file           │ filesystem │ SAFE       │ Read text content from a file in workspace sandbox     │
│ filesystem__write_file          │ filesystem │ SENSITIVE  │ Atomically write or replace a file in workspace        │
│ github__get_repository          │ github     │ SAFE       │ Fetch public GitHub repository metadata via proxy      │
│ postgres__list_tables           │ postgres   │ SAFE       │ Inspect database schema tables in read-only pool       │
│ postgres__execute_query         │ postgres   │ SAFE       │ Execute AST-validated SELECT query against PostgreSQL  │
└─────────────────────────────────┴────────────┴────────────┴────────────────────────────────────────────────────────┘
```
*Key Takeaway:* Tools from distinct upstreams are cleanly prefixed with `<server_id>__<tool_name>` preventing naming collisions.

---

### Step 4: Authorized Agent Execution

TermiCode AI executes a file read through ToolBridge:

```bash
termicode toolbridge call-tool default filesystem__read_file -j '{"path": "demo_evidence.txt"}' --yes
```
*Gateway JSON-RPC Dispatch & Execution:*
```json
{
  "status": "success",
  "tool_name": "filesystem__read_file",
  "duration_ms": 33.21,
  "result": "CONFIDENTIAL_TOOLBRIDGE_E2E_VERIFICATION_PAYLOAD_2026"
}
```

Inspect the SQLite audit trail (`toolbridge.db`):
```sql
SELECT id, timestamp, caller_role, tool_name, server_id, status, duration_ms 
FROM audit_logs ORDER BY id DESC LIMIT 1;
```
*Result:*
```text
id: 1
timestamp: 2026-11-28 20:15:43.100021
caller_role: operator
tool_name: filesystem__read_file
server_id: filesystem
status: SUCCESS
duration_ms: 33.21
```

---

### Step 5: Active Threat Neutralization & Policy Enforcement

#### Scenario 5A: Unauthenticated Request Rejection
An unauthenticated request with missing or spoofed credentials attempts to call an internal tool:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/tools/invoke \
  -H "X-API-Key: invalid_spoofed_key" \
  -H "Content-Type: application/json" \
  -d '{"tool_name": "filesystem__read_file", "arguments": {"path": "test.txt"}}'
```
*HTTP 401 Unauthorized:*
```json
{
  "detail": "Invalid API Key. Access denied."
}
```

#### Scenario 5B: Read-Only Identity Privilege Escalation Attempt
A read-only agent attempts to execute the `SENSITIVE` tool `filesystem__write_file`:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/tools/invoke \
  -H "X-API-Key: $TOOLBRIDGE_READONLY_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tool_name": "filesystem__write_file", "arguments": {"path": "malicious.txt", "content": "attack"}}'
```
*HTTP 403 Forbidden:*
```json
{
  "detail": "Permission Denied: Role 'readonly' is not authorized to execute SENSITIVE tool 'filesystem__write_file'."
}
```
*Audit Log Verification:*
```sql
SELECT caller_role, tool_name, status, response_summary 
FROM audit_logs WHERE status = 'UNAUTHORIZED' ORDER BY id DESC LIMIT 1;
```
*Output:*
```text
caller_role: readonly
tool_name: filesystem__write_file
status: UNAUTHORIZED
response_summary: Permission Denied: Role 'readonly' is not authorized to execute SENSITIVE tool 'filesystem__write_file'.
```

#### Scenario 5C: Path Traversal Attack Blocked by Filesystem Guard
An attacker attempts to escape the designated workspace sandbox using directory traversal:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/tools/invoke \
  -H "X-API-Key: $TOOLBRIDGE_OPERATOR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tool_name": "filesystem__read_file", "arguments": {"path": "../../../Windows/System32/cmd.exe"}}'
```
*HTTP 400 Bad Request:*
```json
{
  "status": "error",
  "detail": "PathSecurityError: Access denied: path resolves outside workspace sandbox root."
}
```

---

### Step 6: Streamable HTTP & DNS Rebinding Containment

ToolBridge supports remote MCP servers over **Streamable HTTP** (`TransportType.STREAMABLE_HTTP`), fortified against Server-Side Request Forgery (SSRF) and Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding:

1. **Strict Transport Policy:** Public HTTP is prohibited; public servers must use TLS (`https://`). Plain HTTP is allowed only for `127.0.0.1` development when `TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true`.
2. **Direct IP Literal Dialing:** `SSRFProtectedNetworkBackend` dials TCP sockets directly to validated IP literals, preventing DNS race conditions between validation and connection.
3. **Socket Peer Address Verification:** Post-connect inspection confirms the connected peer address matches the validated IP.
4. **Cloud Metadata & Private Range Isolation:** Blocks `169.254.169.254`, `metadata.google.internal`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and RFC 6052 IPv6 NAT64 translations.
5. **Redirect Interception & Credential Stripping:** 3xx redirects re-evaluate target URLs against SSRF policies and automatically strip `Authorization` headers on cross-origin redirects.

---

### Step 7: Streamlit Observability & Control Plane

Launch the live observability dashboard:
```bash
streamlit run src/toolbridge/dashboard/app.py
```
- **Live Metrics:** Total tool calls, success rate, denied attempts, and P99 latency.
- **Interactive Tool Runner:** 1-click test scenarios for safe calls, path traversal blocking, and SQL injection blocking.
- **Server Registry:** Real-time toggling (Enable / Disable) and connection status.
- **Audit Log Inspector:** Filter by timestamp, status (`SUCCESS`, `UNAUTHORIZED`, `BLOCKED`), and caller role with masked credentials.
