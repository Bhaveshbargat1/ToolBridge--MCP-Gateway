# ToolBridge MCP Gateway & REST API Developer Guide

This document provides a complete guide for running the **ToolBridge Enterprise Gateway**, connecting via the **REST API** or **MCP (Model Context Protocol)**, performing health checks, discovering tools, and executing tools with authentication.

---

## 1. Gateway Overview & Communication Modes

ToolBridge operates in two complementary communication modes:

| Interface | Protocol | Port / Transport | Intended Consumers |
| :--- | :--- | :--- | :--- |
| **REST Management API** | HTTP / JSON | `http://127.0.0.1:8000` | TermiCode AI, web apps, automated services |
| **Downstream MCP Gateway** | JSON-RPC 2.0 | Standard I/O (`stdio`) | Claude Desktop, Cursor IDE, MCP-native agents |

---

## 2. Configuration & Environment Variables

ToolBridge uses environment variables defined in `.env` (or set in the operating system environment):

```bash
# Gateway Bindings
TOOLBRIDGE_API_HOST=127.0.0.1
TOOLBRIDGE_API_PORT=8000

# Authentication Keys (Minimum 32 characters, cryptographically strong)
TOOLBRIDGE_ADMIN_KEY=toolbridge_adm_key_32_characters_minimum_len_prod
TOOLBRIDGE_OPERATOR_KEY=toolbridge_opr_key_32_characters_minimum_len_prod
TOOLBRIDGE_READONLY_KEY=toolbridge_ro__key_32_characters_minimum_len_prod

# CORS Allowed Origins (Comma-separated)
TOOLBRIDGE_CORS_ORIGINS=http://127.0.0.1,http://localhost,http://127.0.0.1:8000,http://localhost:8000

# Filesystem Sandbox Root Directory
FILESYSTEM_SANDBOX_ROOT=./workspace_sandbox

# Downstream Stdio Client Role (admin, operator, readonly)
TOOLBRIDGE_STDIO_ROLE=readonly
```

---

## 3. How to Run ToolBridge

### A. Starting the REST API Service
To start the FastAPI REST API service on `http://127.0.0.1:8000`:

```powershell
# Using the ToolBridge virtual environment:
& "d:\Personal Projects\Toolbridge - mcp gateway\.venv\Scripts\python.exe" -m toolbridge.api.app
```
Or via Uvicorn directly:
```powershell
& "d:\Personal Projects\Toolbridge - mcp gateway\.venv\Scripts\python.exe" -m uvicorn toolbridge.api.app:app --host 127.0.0.1 --port 8000
```

### B. Starting the Downstream MCP Server (stdio)
For downstream AI clients like Claude Desktop or Cursor that launch tools via subprocess:

```powershell
& "d:\Personal Projects\Toolbridge - mcp gateway\.venv\Scripts\python.exe" -m toolbridge.server.gateway
```

---

## 4. Health Check Endpoint

ToolBridge exposes an unauthenticated health check endpoint to quickly verify service status and uptime.

### Request:
```http
GET /health HTTP/1.1
Host: 127.0.0.1:8000
Accept: application/json
```

### Response:
```json
{
  "status": "healthy",
  "ok": true,
  "gateway": "ToolBridge Enterprise MCP Gateway",
  "version": "0.1.0",
  "uptime_seconds": 45.2,
  "total_servers": 1,
  "connected_servers": 1,
  "total_tools": 7
}
```

### Curl Example:
```bash
curl -X GET "http://127.0.0.1:8000/health"
```

---

## 5. Authentication & Security

All tool discovery and invocation endpoints require authentication.

### Authentication Headers
Provide credentials via either header:
- `X-API-Key: <YOUR_API_KEY>`
- `Authorization: Bearer <YOUR_API_KEY>`

### Role Hierarchy & Permissions
- **`admin`**: Full access to all tools, server registration, and audit logs.
- **`operator`**: Access to `SAFE` and `SENSITIVE` tools (e.g. read and write operations).
- **`readonly`**: Access strictly restricted to `SAFE` tools (e.g. read, search, echo, ping).

### Request Logging & Privacy
All incoming HTTP requests are logged by the gateway logging middleware:
- Logs method, URL path, client IP, response status code, and latency in milliseconds.
- Headers, authorization tokens, passwords, and sensitive request payloads are **never logged**.

---

## 6. Tool Discovery

ToolBridge aggregates tools from all connected upstream servers into a namespaced catalog.

### Request:
```http
GET /api/v1/tools HTTP/1.1
Host: 127.0.0.1:8000
X-API-Key: <YOUR_API_KEY>
Accept: application/json
```

### Response:
```json
{
  "total": 7,
  "tools": [
    {
      "namespaced_name": "filesystem__echo",
      "original_name": "echo",
      "server_id": "filesystem",
      "description": "Echo back input message to test connectivity and parameter transmission.",
      "sensitivity_tier": "SAFE",
      "input_schema": {
        "type": "object",
        "properties": {
          "message": {
            "type": "string",
            "description": "Text message to echo back.",
            "default": "pong"
          }
        }
      }
    },
    {
      "namespaced_name": "filesystem__ping",
      "original_name": "ping",
      "server_id": "filesystem",
      "description": "Ping ToolBridge gateway to verify operational connectivity.",
      "sensitivity_tier": "SAFE",
      "input_schema": {
        "type": "object",
        "properties": {
          "payload": {
            "type": "string",
            "description": "Optional ping payload.",
            "default": "ping"
          }
        }
      }
    },
    {
      "namespaced_name": "filesystem__read_file",
      "original_name": "read_file",
      "server_id": "filesystem",
      "description": "Read text content from a file inside the designated workspace.",
      "sensitivity_tier": "SAFE",
      "input_schema": { ... }
    }
  ]
}
```

---

## 7. Tool Execution & Test Tools

ToolBridge includes built-in test tools (`filesystem__echo` and `filesystem__ping`) specifically for verifying network connectivity and round-trip execution.

### A. Executing the `echo` Test Tool

#### Request:
```http
POST /api/v1/tools/invoke HTTP/1.1
Host: 127.0.0.1:8000
X-API-Key: <YOUR_API_KEY>
Content-Type: application/json

{
  "tool_name": "filesystem__echo",
  "arguments": {
    "message": "Hello from TermiCode AI!"
  }
}
```

#### Response:
```json
{
  "status": "success",
  "tool_name": "filesystem__echo",
  "duration_ms": 3.45,
  "result": "Hello from TermiCode AI!"
}
```

*Note: You can also specify `"tool_name": "echo"` without the prefix; ToolBridge resolves it automatically.*

### B. Executing the `ping` Test Tool

#### Request:
```http
POST /api/v1/tools/invoke HTTP/1.1
Host: 127.0.0.1:8000
X-API-Key: <YOUR_API_KEY>
Content-Type: application/json

{
  "tool_name": "filesystem__ping",
  "arguments": {
    "payload": "heartbeat_check"
  }
}
```

#### Response:
```json
{
  "status": "success",
  "tool_name": "filesystem__ping",
  "duration_ms": 2.81,
  "result": "pong: heartbeat_check"
}
```

---

## 8. Code Examples

### Python (Standard Library - No Dependencies)
```python
import json
from urllib.request import Request, urlopen

BASE_URL = "http://127.0.0.1:8000"
API_KEY = "your_32_character_api_key_here"

# 1. Health check
with urlopen(f"{BASE_URL}/health") as resp:
    print("Health:", json.loads(resp.read().decode("utf-8")))

# 2. List tools
req = Request(f"{BASE_URL}/api/v1/tools", headers={"X-API-Key": API_KEY})
with urlopen(req) as resp:
    tools_data = json.loads(resp.read().decode("utf-8"))
    print(f"Discovered {tools_data['total']} tools.")

# 3. Call echo tool
payload = json.dumps({
    "tool_name": "filesystem__echo",
    "arguments": {"message": "Test round-trip execution"}
}).encode("utf-8")

req = Request(
    f"{BASE_URL}/api/v1/tools/invoke",
    data=payload,
    headers={"X-API-Key": API_KEY, "Content-Type": "application/json"},
    method="POST",
)
with urlopen(req) as resp:
    result = json.loads(resp.read().decode("utf-8"))
    print("Echo Result:", result["result"])
```

### Python (`httpx`)
```python
import httpx

client = httpx.Client(
    base_url="http://127.0.0.1:8000",
    headers={"X-API-Key": "your_32_character_api_key_here"},
)

# Health
health = client.get("/health").json()
print("Health:", health["status"])

# Invoke echo
res = client.post("/api/v1/tools/invoke", json={
    "tool_name": "filesystem__echo",
    "arguments": {"message": "Hello ToolBridge"}
}).json()
print("Result:", res["result"])
```

### cURL
```bash
# 1. Check health
curl -s http://127.0.0.1:8000/health

# 2. List tools
curl -s http://127.0.0.1:8000/api/v1/tools \
  -H "X-API-Key: your_32_character_api_key_here"

# 3. Call echo tool
curl -s -X POST http://127.0.0.1:8000/api/v1/tools/invoke \
  -H "X-API-Key: your_32_character_api_key_here" \
  -H "Content-Type: application/json" \
  -d '{"tool_name": "filesystem__echo", "arguments": {"message": "Hello from cURL"}}'
```

---

## 9. MCP Downstream Client Integration (Claude / Cursor)

To connect an MCP client (such as Claude Desktop or an autonomous agent) to ToolBridge:

Add the following to your MCP client configuration (e.g. `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "toolbridge": {
      "command": "python",
      "args": [
        "-m",
        "toolbridge.server.gateway"
      ],
      "env": {
        "TOOLBRIDGE_STDIO_ROLE": "operator",
        "FILESYSTEM_SANDBOX_ROOT": "d:/Personal Projects/Toolbridge - mcp gateway/workspace_sandbox"
      }
    }
  }
}
```
ToolBridge will dynamically start up, connect to all configured upstream servers, and multiplex their tools to the client over standard input/output.
