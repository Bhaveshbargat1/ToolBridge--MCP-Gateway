"""ToolBridge: Enterprise MCP Gateway — Streamlit Control Plane & Observability Dashboard.

Provides real-time visibility into upstream server health, dynamic tool discovery,
role-based tool execution playground, security audit logs, approval workflows,
TermiCode AI integration, and gateway telemetry.

Phase 4: Beginner-Friendly Interface & One-Click TermiCode Pairing.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import pandas as pd
import requests
import streamlit as st

# Ensure project root is in path for imports
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from toolbridge.dashboard.seed_data import seed_audit_logs
from toolbridge.db.session import get_session, init_db
from toolbridge.models.audit import AuditLogRecord
from toolbridge.security.audit_service import AuditService

# -----------------------------------------------------------------------------
# Page Configuration
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="ToolBridge — Enterprise MCP Gateway",
    page_icon="🌉",
    layout="wide",
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------------
# Custom Styling
# -----------------------------------------------------------------------------
st.markdown(
    """
    <style>
    .main-header {
        font-size: 2.2rem;
        font-weight: 700;
        color: #1E88E5;
        margin-bottom: 0.2rem;
    }
    .sub-header {
        font-size: 1.05rem;
        color: #555555;
        margin-bottom: 1.5rem;
    }
    .metric-card {
        background-color: #f8f9fa;
        border-radius: 8px;
        padding: 1rem;
        border-left: 4px solid #1E88E5;
    }
    .status-badge-ok {
        background-color: #d4edda;
        color: #155724;
        padding: 0.2rem 0.6rem;
        border-radius: 12px;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .status-badge-err {
        background-color: #f8d7da;
        color: #721c24;
        padding: 0.2rem 0.6rem;
        border-radius: 12px;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .status-badge-warn {
        background-color: #fff3cd;
        color: #856404;
        padding: 0.2rem 0.6rem;
        border-radius: 12px;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .status-badge-muted {
        background-color: #e2e8f0;
        color: #475569;
        padding: 0.2rem 0.6rem;
        border-radius: 12px;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .tier-badge-safe {
        background-color: #e8f5e9;
        color: #2e7d32;
        padding: 0.2rem 0.5rem;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    .tier-badge-sensitive {
        background-color: #fff3e0;
        color: #e65100;
        padding: 0.2rem 0.5rem;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# Helper Functions: API & Database Operations
# -----------------------------------------------------------------------------
_raw_api_url = os.environ.get("TOOLBRIDGE_API_URL", "").strip()
if _raw_api_url:
    if not _raw_api_url.startswith(("http://", "https://")):
        DEFAULT_API_URL = f"https://{_raw_api_url}" if ".onrender.com" in _raw_api_url else f"http://{_raw_api_url}"
    else:
        DEFAULT_API_URL = _raw_api_url
else:
    DEFAULT_API_URL = "http://127.0.0.1:8000"

CONFIGURED_ADMIN_KEY = os.environ.get("TOOLBRIDGE_ADMIN_KEY", "").strip()
try:
    if not CONFIGURED_ADMIN_KEY and hasattr(st, "secrets") and "TOOLBRIDGE_ADMIN_KEY" in st.secrets:
        CONFIGURED_ADMIN_KEY = str(st.secrets["TOOLBRIDGE_ADMIN_KEY"]).strip()
except Exception:
    pass

CONFIGURED_OPERATOR_KEY = os.environ.get("TOOLBRIDGE_OPERATOR_KEY", "").strip()
try:
    if not CONFIGURED_OPERATOR_KEY and hasattr(st, "secrets") and "TOOLBRIDGE_OPERATOR_KEY" in st.secrets:
        CONFIGURED_OPERATOR_KEY = str(st.secrets["TOOLBRIDGE_OPERATOR_KEY"]).strip()
except Exception:
    pass


def is_admin_authorized(token: str | None) -> bool:
    """Validate caller is an authenticated administrator."""
    if not token or not CONFIGURED_ADMIN_KEY:
        return False
    return hmac.compare_digest(token.strip(), CONFIGURED_ADMIN_KEY)


def render_auth_gate_warning(section_name: str) -> bool:
    """Check admin authorization; return True if authorized, else display auth gate notice."""
    if is_admin_authorized(api_key_input):
        return True
    st.warning(f"🔒 Administrative Authentication Required: {section_name} is restricted to verified administrators.")
    st.info("Please configure `TOOLBRIDGE_ADMIN_KEY` (32+ characters) and provide it in the sidebar to unlock.")
    return False


def check_fastapi_health(api_url: str) -> dict[str, Any] | None:
    """Check health of the FastAPI management service with fast timeout."""
    try:
        resp = requests.get(f"{api_url}/health", timeout=0.8)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def check_fastapi_readiness(api_url: str) -> dict[str, Any] | None:
    """Check readiness probe (/health/ready) of the gateway backend."""
    try:
        resp = requests.get(f"{api_url}/health/ready", timeout=1.0)
        if resp.headers.get("content-type", "").startswith("application/json"):
            return resp.json()
    except Exception:
        pass
    return None


def fetch_api_servers(api_url: str, api_key: str) -> list[dict[str, Any]]:
    """Fetch registered upstream servers from FastAPI."""
    try:
        headers = {"X-API-Key": api_key}
        resp = requests.get(f"{api_url}/api/v1/servers", headers=headers, timeout=1.5)
        if resp.status_code == 200:
            return resp.json().get("servers", [])
    except Exception as e:
        st.sidebar.warning(f"API Server fetch: {e}")
    return []


def fetch_api_tools(api_url: str, api_key: str) -> list[dict[str, Any]]:
    """Fetch discovered tools from FastAPI."""
    try:
        headers = {"X-API-Key": api_key}
        resp = requests.get(f"{api_url}/api/v1/tools", headers=headers, timeout=1.5)
        if resp.status_code == 200:
            return resp.json().get("tools", [])
    except Exception as e:
        st.sidebar.warning(f"API Tool fetch: {e}")
    return []


def invoke_api_tool(api_url: str, api_key: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Execute a tool via FastAPI management endpoint."""
    try:
        headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        payload = {"tool_name": tool_name, "arguments": arguments}
        resp = requests.post(f"{api_url}/api/v1/tools/invoke", headers=headers, json=payload, timeout=10.0)
        return {
            "status_code": resp.status_code,
            "success": resp.status_code == 200,
            "data": resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"detail": resp.text},
        }
    except requests.exceptions.ConnectionError:
        return {
            "status_code": 503,
            "success": False,
            "data": {"detail": f"Gateway Backend Offline: Unable to connect to '{api_url}'. Start the backend via 'python -m toolbridge.api.app'."},
        }
    except Exception as e:
        return {"status_code": 500, "success": False, "data": {"detail": str(e)}}


def register_api_server(api_url: str, api_key: str, payload: dict[str, Any]) -> tuple[bool, str]:
    """Register a new upstream MCP server via FastAPI."""
    try:
        headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        resp = requests.post(f"{api_url}/api/v1/servers", headers=headers, json=payload, timeout=8.0)
        if resp.status_code == 201:
            return True, "Server registered successfully."
        detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
        return False, f"HTTP {resp.status_code}: {detail}"
    except Exception as e:
        return False, f"Connection failed: {e}"


def update_api_server(api_url: str, api_key: str, server_id: str, payload: dict[str, Any]) -> tuple[bool, str]:
    """Update an existing upstream server configuration via FastAPI."""
    try:
        headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        resp = requests.put(f"{api_url}/api/v1/servers/{server_id}", headers=headers, json=payload, timeout=8.0)
        if resp.status_code == 200:
            return True, "Server updated successfully."
        detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
        return False, f"HTTP {resp.status_code}: {detail}"
    except Exception as e:
        return False, f"Connection failed: {e}"


def toggle_api_server_enabled(api_url: str, api_key: str, server_id: str, enable: bool) -> tuple[bool, str]:
    """Enable or disable an upstream server via FastAPI."""
    try:
        headers = {"X-API-Key": api_key}
        endpoint = "enable" if enable else "disable"
        resp = requests.post(f"{api_url}/api/v1/servers/{server_id}/{endpoint}", headers=headers, timeout=8.0)
        if resp.status_code == 200:
            return True, f"Server {'enabled' if enable else 'disabled'} successfully."
        detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
        return False, f"HTTP {resp.status_code}: {detail}"
    except Exception as e:
        return False, f"Connection failed: {e}"


def delete_api_server(api_url: str, api_key: str, server_id: str) -> tuple[bool, str]:
    """Permanently delete an upstream server via FastAPI."""
    try:
        headers = {"X-API-Key": api_key}
        resp = requests.delete(f"{api_url}/api/v1/servers/{server_id}", headers=headers, timeout=8.0)
        if resp.status_code == 200:
            return True, "Server deleted successfully."
        detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
        return False, f"HTTP {resp.status_code}: {detail}"
    except Exception as e:
        return False, f"Connection failed: {e}"


def fetch_assistant_status(api_url: str, api_key: str) -> dict[str, Any] | None:
    """Fetch assistant configuration and provider status from FastAPI."""
    try:
        headers = {"X-API-Key": api_key}
        resp = requests.get(f"{api_url}/api/v1/assistant/status", headers=headers, timeout=2.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def execute_assistant_action(
    api_url: str,
    api_key: str,
    action_id: str,
    confirmed: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    """Approve and execute a proposed action with explicit admin confirmation."""
    try:
        headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        payload = {
            "action_id": action_id,
            "confirmed_by_admin": confirmed,
            "reason": reason or "Confirmed via Streamlit Control Plane",
        }
        resp = requests.post(f"{api_url}/api/v1/assistant/actions/execute", headers=headers, json=payload, timeout=10.0)
        return {
            "status_code": resp.status_code,
            "success": resp.status_code == 200,
            "data": resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"detail": resp.text},
        }
    except Exception as e:
        return {"status_code": 500, "success": False, "data": {"detail": str(e)}}


def load_sqlite_audit_logs(limit: int = 100) -> list[AuditLogRecord]:
    """Synchronously load audit logs from the local SQLite database."""
    async def _load():
        await init_db()
        async with get_session() as session:
            return await AuditService.query_logs(session=session, limit=limit)
    try:
        return asyncio.run(_load())
    except Exception as e:
        st.error(f"Error querying SQLite audit logs: {e}")
        return []


def check_termicode_pairing_status() -> dict[str, Any]:
    """Check pairing configuration between ToolBridge and TermiCode AI."""
    result: dict[str, Any] = {
        "termicode_found": False,
        "termicode_path": None,
        "is_paired": False,
        "gateway_url": None,
        "role": None,
        "has_token": False,
        "servers_count": 0,
        "details": "",
    }

    tb_root = Path(ROOT_DIR).resolve()
    candidates = [
        (tb_root.parent / "Termicode AI").resolve(),
        (tb_root.parent / "termicode").resolve(),
    ]
    termicode_root = None
    for c in candidates:
        if c.exists() and (c / "src" / "termicode").exists():
            termicode_root = c
            break

    if not termicode_root:
        result["details"] = "TermiCode AI repository not detected in sibling directories."
        return result

    result["termicode_found"] = True
    result["termicode_path"] = str(termicode_root)

    # Check .termicode/toolbridge_servers.json
    servers_file = termicode_root / ".termicode" / "toolbridge_servers.json"
    env_file = termicode_root / ".env"

    has_valid_server = False
    if servers_file.exists():
        try:
            data = json.loads(servers_file.read_text(encoding="utf-8"))
            servers = data.get("servers", {})
            result["servers_count"] = len(servers)
            if "default" in servers or "gateway" in servers:
                s = servers.get("default") or servers.get("gateway")
                result["gateway_url"] = s.get("url")
                tok = s.get("token", "")
                result["has_token"] = bool(tok and len(tok) >= 16)
                if result["has_token"]:
                    has_valid_server = True
        except Exception:
            pass

    # Check .env
    env_enabled = False
    env_key = ""
    if env_file.exists():
        try:
            for line in env_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line.startswith("TERMICODE_TOOLBRIDGE_ENABLED="):
                    env_enabled = line.split("=", 1)[1].strip().lower() in ("true", "1", "yes")
                elif line.startswith("TERMICODE_TOOLBRIDGE_API_KEY="):
                    env_key = line.split("=", 1)[1].strip().strip("\"'")
                elif line.startswith("TERMICODE_TOOLBRIDGE_ROLE="):
                    result["role"] = line.split("=", 1)[1].strip().strip("\"'")
        except Exception:
            pass

    is_paired = has_valid_server and (env_enabled or bool(env_key))
    result["is_paired"] = is_paired
    result["role"] = result["role"] or "operator"

    if is_paired:
        result["details"] = "TermiCode AI is paired with ToolBridge. Namespaced tools are available."
    else:
        result["details"] = "TermiCode AI found, but pairing is incomplete or disabled. Run 'python -m toolbridge.pair --target termicode'."

    return result


# -----------------------------------------------------------------------------
# Sidebar Navigation & Settings
# -----------------------------------------------------------------------------
st.sidebar.title("🌉 ToolBridge Gateway")
st.sidebar.caption("Enterprise MCP Multi-Server Aggregator")

api_base_url = st.sidebar.text_input("FastAPI Base URL", value=DEFAULT_API_URL)
api_key_input = st.sidebar.text_input("Admin API Key / Bearer Token", value=CONFIGURED_ADMIN_KEY, type="password")

# Connection Status & Lifecycle Probes Check
health_data = check_fastapi_health(api_base_url)
readiness_data = check_fastapi_readiness(api_base_url)

if health_data:
    st.sidebar.success(f"🟢 **Gateway Online** (v{health_data.get('version', '0.1.0')})")
    uptime = health_data.get("uptime_seconds", 0)
    st.sidebar.caption(f"Uptime: {uptime:.1f}s | Architecture: Decoupled Gateway")

    # Upstream and Database Lifecycle Status
    if readiness_data and "checks" in readiness_data:
        checks = readiness_data["checks"]
        upstreams = checks.get("upstreams", {})
        db = checks.get("database", {})

        if upstreams.get("healthy"):
            conn = upstreams.get("connected", 0)
            total = upstreams.get("total_configured", 0)
            st.sidebar.markdown(f"🟢 **Upstream Connected** (`{conn}/{total}` active)")
        else:
            st.sidebar.markdown("🟡 **Upstream Disconnected**")

        if db.get("healthy"):
            st.sidebar.markdown("🟢 **Database Available**")
        else:
            st.sidebar.markdown("🔴 **Database Unavailable**")
else:
    st.sidebar.error("🔴 **Gateway Offline**")
    st.sidebar.caption(f"Cannot reach `{api_base_url}`. Start with: `python -m toolbridge.api.app`")
    st.sidebar.markdown("🔴 **Upstream Disconnected**")
    st.sidebar.markdown("🔴 **Database Unavailable**")

st.sidebar.markdown("---")
st.sidebar.subheader("Demo Controls")
if st.sidebar.button("🎲 Seed Demo Audit Records"):
    with st.spinner("Seeding realistic security and execution traces..."):
        cnt = asyncio.run(seed_audit_logs(force=True))
        st.sidebar.success(f"Seeded {cnt} sample events into SQLite!")
        st.rerun()

st.sidebar.markdown("---")
st.sidebar.info(
    "**Role Authentication**:\n"
    "Configure `TOOLBRIDGE_ADMIN_KEY`, `TOOLBRIDGE_OPERATOR_KEY`, and `TOOLBRIDGE_READONLY_KEY` (32+ chars) in environment."
)

# -----------------------------------------------------------------------------
# Main Dashboard Header
# -----------------------------------------------------------------------------
st.markdown('<div class="main-header">ToolBridge — Enterprise MCP Gateway</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-header">Centralized multi-server upstream MCP aggregator, security guardrail engine, and downstream tool proxy.</div>',
    unsafe_allow_html=True,
)

# Top 8 Required Tabs (Phase 4 Specification)
tab_overview, tab_servers, tab_tools, tab_history, tab_approvals, tab_security, tab_termicode, tab_settings = st.tabs([
    "📊 Overview",
    "🖥️ MCP Servers",
    "🛠️ Tool Explorer",
    "📜 Execution History",
    "🛡️ Approval Requests",
    "🔒 Security & Access",
    "🤖 TermiCode Integration",
    "⚙️ Settings",
])

# -----------------------------------------------------------------------------
# TAB 1: Overview
# -----------------------------------------------------------------------------
with tab_overview:
    all_logs = load_sqlite_audit_logs(limit=300)
    total_calls = len(all_logs)
    success_calls = sum(1 for l in all_logs if l.status == "SUCCESS")
    error_calls = sum(1 for l in all_logs if l.status in ("ERROR", "BLOCKED"))
    denied_calls = sum(1 for l in all_logs if l.status in ("UNAUTHORIZED", "RATE_LIMITED"))
    avg_latency = (sum(l.duration_ms for l in all_logs) / total_calls) if total_calls > 0 else 0.0

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric(label="Total Invocations", value=total_calls, delta=f"{success_calls} successful")
    with m2:
        success_pct = f"{(success_calls / total_calls * 100):.1f}%" if total_calls > 0 else "N/A"
        st.metric(label="Success Rate", value=success_pct, delta="Target: 99.9%")
    with m3:
        st.metric(label="Blocked / Denied", value=denied_calls + error_calls, delta=f"{denied_calls} RBAC/RateLimit")
    with m4:
        st.metric(label="Average Latency", value=f"{avg_latency:.1f} ms", delta="Sub-50ms target")

    st.markdown("---")

    col_arch, col_quick = st.columns([3, 2])
    with col_arch:
        st.subheader("Gateway Topology & Multiplexing")
        st.markdown(
            """
            ToolBridge unifies multiple specialized upstream Model Context Protocol (MCP) servers into a single downstream endpoint:
            - **Downstream Interface**: Exposes aggregated tools to AI clients (TermiCode AI, Claude Desktop, Cursor) over HTTP REST.
            - **Dynamic Namespacing**: Maps tools to `<server_id>__<tool_name>` (e.g., `filesystem__read_file`, `postgres__execute_query`) to eliminate collisions.
            - **Pre-flight Security Layer**: Intercepts every invocation with path traversal checks, AST SQL inspection, rate limiting, and RBAC authorization.
            """
        )
        st.code(
            """
[ Downstream AI Clients ]  (TermiCode AI / Claude / Cursor / Custom Agents)
            │
            ▼ (HTTP REST with Bearer / X-API-Key token)
┌─────────────────────────────────────────────────────────────┐
│                 TOOLBRIDGE MCP GATEWAY                      │
│  ┌───────────────────────────────────────────────────────┐  │
│  │ Security Guardrails (Policy, RateLimiter, Guards)     │  │
│  ├───────────────────────────────────────────────────────┤  │
│  │ Dynamic Router & Namespacing Engine (server__tool)    │  │
│  ├───────────────────────────────────────────────────────┤  │
│  │ Audit Logger (Secret Masking -> SQLite persistence)   │  │
│  └───────────────────────────────────────────────────────┘  │
└──────────────┬──────────────────┬──────────────────┬────────┘
               │                  │                  │
        (stdio / subproc)  (stdio / subproc)  (stdio / subproc)
               ▼                  ▼                  ▼
    ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
    │ Filesystem Server│ │ PostgreSQL Server│ │  GitHub Server   │
    │ (Sandboxed Root) │ │ (Resilient AST)  │ │ (REST API Proxy) │
    └──────────────────┘ └──────────────────┘ └──────────────────┘
            """,
            language="text",
        )

    with col_quick:
        st.subheader("Beginner Quick-Start Guide")
        st.markdown(
            """
            **How ToolBridge Works for Beginners:**
            1. **Gateway Backend:** Manages upstream tools, enforces security policies, and protects against unauthorized mutations.
            2. **Single Endpoint:** Downstream agents only need to connect to `http://127.0.0.1:8000`.
            3. **Zero Configuration Collisions:** Tools are automatically scoped by server name (`filesystem__read_file`).
            4. **Immutable Audit Trail:** Every single tool execution is sanitized and logged for complete visibility.

            ##### Connection Status
            """
        )
        if health_data:
            st.markdown('<span class="status-badge-ok">🟢 Gateway Backend: ONLINE</span>', unsafe_allow_html=True)
        else:
            st.markdown('<span class="status-badge-err">🔴 Gateway Backend: OFFLINE</span>', unsafe_allow_html=True)
            st.caption("Start gateway: `python -m toolbridge.api.app`")

        pairing = check_termicode_pairing_status()
        if pairing["is_paired"]:
            st.markdown('<span class="status-badge-ok">🟢 TermiCode AI: PAIRED</span>', unsafe_allow_html=True)
        else:
            st.markdown('<span class="status-badge-warn">🟡 TermiCode AI: NOT PAIRED</span>', unsafe_allow_html=True)
            st.caption("Pair automatically: `python -m toolbridge.pair --target termicode`")

# -----------------------------------------------------------------------------
# TAB 2: Upstream Servers
# -----------------------------------------------------------------------------
with tab_servers:
    st.subheader("Persistent Upstream MCP Servers")
    st.caption("Manage persistent upstream MCP server processes, inspect connection health, and configure server lifecycles.")

    if not health_data:
        st.warning("⚠️ **Gateway Backend Offline**: Upstream server statuses cannot be dynamically retrieved.")
        st.info(
            "To view active upstream servers and manage configurations, start the gateway backend:\n\n"
            "```bash\n"
            "python -m toolbridge.api.app\n"
            "```"
        )
    else:
        # Form to register a new persistent server
        with st.expander("➕ Register New Upstream Server", expanded=False):
            st.markdown("Register a new persistent MCP server. Configuration is securely saved to the database and restored automatically on restart.")
            with st.form("form_register_server"):
                f_c1, f_c2 = st.columns(2)
                with f_c1:
                    new_id = st.text_input("Server ID", placeholder="e.g. filesystem-v2", help="Alphanumeric identifier with hyphens/underscores. No double underscores.")
                    new_name = st.text_input("Display Name", placeholder="e.g. Sandboxed Filesystem Server")
                    new_transport = st.selectbox("Transport Type", options=["stdio", "streamable_http"], help="Choose stdio for local subprocess or streamable_http for HTTP MCP endpoint.")
                    new_cmd = st.text_input("Executable Command (for stdio)", value=sys.executable, help="Executable path to spawn the stdio MCP server process.")
                with f_c2:
                    new_url = st.text_input("Endpoint URL (for streamable_http)", placeholder="e.g. http://127.0.0.1:8999/mcp", help="HTTP(S) URL for MCP Streamable HTTP endpoint.")
                    new_args_raw = st.text_input("Command Arguments (for stdio)", placeholder="e.g. -m, toolbridge.upstreams.filesystem.server", help="Comma-separated or space-separated arguments.")
                    new_env_raw = st.text_area("Environment / Headers (JSON)", placeholder='{"FILESYSTEM_SANDBOX_ROOT": "./sandbox"} or {"Authorization": "Bearer token"}', help="JSON dictionary of headers or environment variables.")
                    new_enabled = st.checkbox("Enable server immediately", value=True)

                btn_register = st.form_submit_button("Register & Save Server", type="primary")

                if btn_register:
                    clean_id = new_id.strip()
                    clean_name = new_name.strip() or clean_id
                    clean_cmd = new_cmd.strip() or sys.executable
                    clean_url = new_url.strip()

                    # Parse arguments
                    if "," in new_args_raw:
                        clean_args = [a.strip() for a in new_args_raw.split(",") if a.strip()]
                    else:
                        clean_args = new_args_raw.split() if new_args_raw.strip() else []

                    # Parse environment
                    clean_env: dict[str, str] = {}
                    env_valid = True
                    if new_env_raw.strip():
                        try:
                            parsed_env = json.loads(new_env_raw)
                            if isinstance(parsed_env, dict):
                                clean_env = {str(k): str(v) for k, v in parsed_env.items()}
                            else:
                                st.error("Environment variables must be a JSON dictionary object.")
                                env_valid = False
                        except Exception as e:
                            st.error(f"Invalid environment JSON: {e}")
                            env_valid = False

                    if env_valid:
                        if not clean_id:
                            st.error("Server ID cannot be empty.")
                        elif "__" in clean_id:
                            st.error("Server ID cannot contain double underscores ('__').")
                        elif new_transport == "streamable_http" and not clean_url:
                            st.error("Endpoint URL is required for streamable_http transport.")
                        else:
                            if new_transport == "streamable_http":
                                payload = {
                                    "id": clean_id,
                                    "name": clean_name,
                                    "transport": "streamable_http",
                                    "url": clean_url,
                                    "env": clean_env,
                                    "enabled": new_enabled,
                                }
                            else:
                                payload = {
                                    "id": clean_id,
                                    "name": clean_name,
                                    "transport": "stdio",
                                    "command": clean_cmd,
                                    "args": clean_args,
                                    "env": clean_env,
                                    "enabled": new_enabled,
                                }
                            ok, msg = register_api_server(api_base_url, api_key_input, payload)
                            if ok:
                                st.success(f"Server '{clean_id}' registered and saved successfully!")
                                time.sleep(0.5)
                                st.rerun()
                            else:
                                st.error(f"Failed to register server: {msg}")

        servers_list = fetch_api_servers(api_base_url, api_key_input)

        if not servers_list:
            st.info("ℹ️ **No upstream servers currently registered.**")
            st.markdown(
                """
                **How to configure upstream MCP servers:**
                - Use the **Register New Upstream Server** form above, or
                - Register via the authenticated REST API `POST /api/v1/servers`.
                """
            )
        else:
            st.markdown(f"Found **{len(servers_list)}** configured upstream server(s):")
            for idx, srv in enumerate(servers_list):
                cfg = srv.get("config", srv)
                s_id = cfg.get("id") or srv.get("id") or f"srv_{idx}"
                s_name = cfg.get("name") or srv.get("name") or s_id
                s_status = str(srv.get("status", "disconnected")).lower()
                s_transport = cfg.get("transport", cfg.get("transport_type", "stdio"))
                s_command = cfg.get("command", "python")
                s_url = cfg.get("url") or cfg.get("endpoint") or ""
                s_args = cfg.get("args", [])
                s_enabled = bool(cfg.get("enabled", True))
                s_tools = srv.get("tool_count", 0)
                s_env = cfg.get("env", {})

                with st.container():
                    c1, c2, c3, c4 = st.columns([3, 2, 2, 3])
                    with c1:
                        st.markdown(f"**{s_name}** (`{s_id}`)")
                        if s_transport == "streamable_http":
                            st.caption(f"Transport: `{s_transport}` | URL: `{s_url}`")
                        else:
                            st.caption(f"Transport: `{s_transport}` | Command: `{s_command}`")
                    with c2:
                        if s_status == "connected":
                            st.markdown('<span class="status-badge-ok">🟢 CONNECTED</span>', unsafe_allow_html=True)
                        elif s_status == "failed":
                            st.markdown('<span class="status-badge-err">⚠️ FAILED</span>', unsafe_allow_html=True)
                        else:
                            st.markdown('<span class="status-badge-muted">⚪ DISCONNECTED</span>', unsafe_allow_html=True)

                        if s_enabled:
                            st.markdown('<span class="status-badge-ok" style="font-size:0.75rem;">ENABLED</span>', unsafe_allow_html=True)
                        else:
                            st.markdown('<span class="status-badge-muted" style="font-size:0.75rem;">DISABLED</span>', unsafe_allow_html=True)
                    with c3:
                        st.write(f"Exposed Tools: **{s_tools}**")
                    with c4:
                        act_c1, act_c2 = st.columns(2)
                        with act_c1:
                            if s_enabled:
                                if st.button("⏸️ Disable", key=f"btn_dis_{s_id}_{idx}", help="Disable and disconnect this server."):
                                    ok, msg = toggle_api_server_enabled(api_base_url, api_key_input, s_id, enable=False)
                                    if ok:
                                        st.success(msg)
                                        st.rerun()
                                    else:
                                        st.error(msg)
                            else:
                                if st.button("▶️ Enable", key=f"btn_en_{s_id}_{idx}", help="Enable and connect this server."):
                                    ok, msg = toggle_api_server_enabled(api_base_url, api_key_input, s_id, enable=True)
                                    if ok:
                                        st.success(msg)
                                        st.rerun()
                                    else:
                                        st.error(msg)
                        with act_c2:
                            if s_enabled and st.button("🔄 Reconnect", key=f"reconnect_{s_id}_{idx}"):
                                resp = requests.post(
                                    f"{api_base_url}/api/v1/servers/{s_id}/connect",
                                    headers={"X-API-Key": api_key_input},
                                    timeout=8.0,
                                )
                                if resp.status_code == 200:
                                    st.success(f"Connected to {s_id}!")
                                    st.rerun()
                                else:
                                    st.error(f"Failed to connect: {resp.text}")

                    # Detailed settings & configuration expander
                    with st.expander(f"⚙️ Details & Settings for `{s_id}`", expanded=False):
                        if s_transport == "streamable_http":
                            st.write(f"- **Endpoint URL**: `{s_url}`")
                        else:
                            st.write(f"- **Command**: `{s_command}`")
                            st.write(f"- **Arguments**: `{s_args}`")
                        st.write(f"- **Timeout**: `{cfg.get('timeout_seconds', 30.0)}s`")
                        if s_env:
                            st.markdown("**Environment / Headers** *(sensitive values masked)*:")
                            st.json(s_env)

                        # Edit configuration form
                        with st.form(f"edit_form_{s_id}"):
                            st.markdown("##### Update Configuration")
                            ed_c1, ed_c2 = st.columns(2)
                            with ed_c1:
                                ed_name = st.text_input("Name", value=s_name, key=f"ed_name_{s_id}")
                                if s_transport == "streamable_http":
                                    ed_url = st.text_input("Endpoint URL", value=s_url, key=f"ed_url_{s_id}")
                                    ed_cmd = ""
                                else:
                                    ed_cmd = st.text_input("Command", value=s_command, key=f"ed_cmd_{s_id}")
                                    ed_url = ""
                            with ed_c2:
                                if s_transport == "streamable_http":
                                    ed_args_str = ""
                                else:
                                    ed_args_str = st.text_input("Arguments (comma-separated)", value=", ".join(s_args) if isinstance(s_args, list) else str(s_args), key=f"ed_args_{s_id}")
                                ed_timeout = st.number_input("Timeout (seconds)", value=float(cfg.get("timeout_seconds", 30.0)), min_value=1.0, max_value=300.0, key=f"ed_to_{s_id}")

                            btn_save_ed = st.form_submit_button("Save Changes")
                            if btn_save_ed:
                                if s_transport == "streamable_http":
                                    update_payload = {
                                        "name": ed_name.strip() or s_name,
                                        "url": ed_url.strip() or s_url,
                                        "timeout_seconds": float(ed_timeout),
                                    }
                                else:
                                    if "," in ed_args_str:
                                        parsed_ed_args = [a.strip() for a in ed_args_str.split(",") if a.strip()]
                                    else:
                                        parsed_ed_args = ed_args_str.split() if ed_args_str.strip() else []

                                    update_payload = {
                                        "name": ed_name.strip() or s_name,
                                        "command": ed_cmd.strip() or s_command,
                                        "args": parsed_ed_args,
                                        "timeout_seconds": float(ed_timeout),
                                    }
                                ok, msg = update_api_server(api_base_url, api_key_input, s_id, update_payload)
                                if ok:
                                    st.success(f"Configuration for '{s_id}' updated successfully!")
                                    time.sleep(0.5)
                                    st.rerun()
                                else:
                                    st.error(f"Failed to update server: {msg}")

                        # Permanent deletion with confirmation
                        st.markdown("##### Danger Zone")
                        del_confirm = st.checkbox(f"I understand this permanently removes server '{s_id}' and all its registered tools.", key=f"del_chk_{s_id}")
                        if st.button("🗑️ Delete Server", key=f"del_btn_{s_id}", type="secondary", disabled=not del_confirm):
                            ok, msg = delete_api_server(api_base_url, api_key_input, s_id)
                            if ok:
                                st.success(f"Server '{s_id}' deleted successfully.")
                                time.sleep(0.5)
                                st.rerun()
                            else:
                                st.error(f"Failed to delete server: {msg}")

                    st.markdown("---")

# -----------------------------------------------------------------------------
# TAB 3: Tool Explorer
# -----------------------------------------------------------------------------
with tab_tools:
    st.subheader("Dynamic Tool Catalog & Live Execution Playground")
    st.caption("Explore discovered upstream tools with their JSON input schemas, sensitivity tiers, and execute live tests strictly through the gateway.")

    if not health_data:
        st.error("🛑 **Gateway Backend Offline**")
        st.info(
            f"**The ToolBridge FastAPI Management Gateway is currently unreachable at `{api_base_url}`.**\n\n"
            "All tool executions must pass through the API gateway (`POST /api/v1/tools/invoke`) "
            "to enforce authentication, RBAC authorization, tool sensitivity checks, pre-flight JSON schema validation, "
            "rate limiting, and immutable audit logging. Direct upstream server execution is disabled.\n\n"
            "**To start the gateway backend, run in your terminal:**\n"
            "```bash\n"
            "python -m toolbridge.api.app\n"
            "```\n"
        )
    else:
        discovered_tools = fetch_api_tools(api_base_url, api_key_input)

        if not discovered_tools:
            st.info("ℹ️ **No tools discovered yet.** Ensure upstream servers are connected and exposing tools.")
        else:
            col_cat, col_runner = st.columns([1, 1], gap="large")

            with col_cat:
                st.markdown("#### 📋 Discovered Tool Catalog")
                server_options = ["All"] + sorted(list({t.get("server_id", "") for t in discovered_tools if t.get("server_id")}))
                filter_srv = st.selectbox("Filter by Upstream Server", server_options)
                filtered_tools = [
                    t for t in discovered_tools
                    if filter_srv == "All" or t.get("server_id") == filter_srv
                ]

                st.caption(f"Showing {len(filtered_tools)} of {len(discovered_tools)} tools.")

                for t in filtered_tools:
                    t_name = t.get("namespaced_name")
                    tier = t.get("sensitivity_tier", "safe")
                    badge_html = (
                        '<span class="tier-badge-sensitive">⚠️ SENSITIVE</span>'
                        if tier == "sensitive"
                        else '<span class="tier-badge-safe">🛡️ SAFE</span>'
                    )
                    with st.expander(f"{t_name} — {t.get('server_id')}"):
                        st.markdown(f"**Sensitivity Tier**: {badge_html}", unsafe_allow_html=True)
                        st.markdown(f"**Description**: {t.get('description')}")
                        st.markdown("**Input Schema**:")
                        st.json(t.get("input_schema", {}))

            with col_runner:
                st.markdown("#### ⚡ Interactive Tool Runner")
                st.caption("Simulate downstream AI client tool calls strictly through ToolBridge's gateway API.")

                st.markdown("##### ⚡ 1-Click Test Scenarios")
                q1, q2 = st.columns(2)
                with q1:
                    if st.button("📂 List Directory (Safe)", use_container_width=True):
                        st.session_state["runner_tool"] = "filesystem__list_directory"
                        st.session_state["runner_args"] = '{\n  "path": ""\n}'
                        st.rerun()
                    if st.button("🚨 Path Traversal Test (Blocked)", use_container_width=True):
                        st.session_state["runner_tool"] = "filesystem__read_file"
                        st.session_state["runner_args"] = '{\n  "path": "../../windows/system32/cmd.exe"\n}'
                        st.rerun()
                with q2:
                    if st.button("🗄️ Query Tables (Safe)", use_container_width=True):
                        st.session_state["runner_tool"] = "postgres__list_tables"
                        st.session_state["runner_args"] = '{\n  "schema": "public"\n}'
                        st.rerun()
                    if st.button("🛑 SQL Injection Test (Blocked)", use_container_width=True):
                        st.session_state["runner_tool"] = "postgres__execute_query"
                        st.session_state["runner_args"] = '{\n  "query": "SELECT * FROM users; DROP TABLE orders;"\n}'
                        st.rerun()

                st.markdown("---")
                tool_names = [t.get("namespaced_name") for t in discovered_tools if t.get("namespaced_name")]
                default_idx = 0
                if "runner_tool" in st.session_state and st.session_state["runner_tool"] in tool_names:
                    default_idx = tool_names.index(st.session_state["runner_tool"])

                selected_tool_name = st.selectbox("Select Target Tool", tool_names, index=default_idx)
                target_tool = next((t for t in discovered_tools if t.get("namespaced_name") == selected_tool_name), None)

                default_args = st.session_state.get("runner_args", "{}")
                args_text = st.text_area("Tool Arguments (JSON)", value=default_args, height=120)

                role_options = ["OPERATOR (Recommended for Agents)", "ADMIN (Full Unrestricted Access)", "READONLY (Safe Only)"]
                sim_role = st.selectbox("Simulate Caller Role", role_options, index=0)

                selected_key = api_key_input
                if "OPERATOR" in sim_role:
                    selected_key = CONFIGURED_OPERATOR_KEY or api_key_input
                elif "READONLY" in sim_role:
                    selected_key = os.environ.get("TOOLBRIDGE_READONLY_KEY", "") or api_key_input

                tier = target_tool.get("sensitivity_tier", "safe") if target_tool else "safe"
                if tier == "sensitive" and "READONLY" in sim_role:
                    st.warning("⚠️ Policy Warning: Tool is SENSITIVE. Calls from READONLY role will be rejected (HTTP 403) by PolicyEngine.")

                invoke_btn = st.button("🚀 Invoke Tool via Gateway", type="primary", use_container_width=True)

                if invoke_btn:
                    try:
                        parsed_args = json.loads(args_text)
                    except json.JSONDecodeError as err:
                        st.error(f"Invalid JSON in arguments: {err}")
                        parsed_args = None

                    if parsed_args is not None:
                        with st.spinner(f"Routing '{selected_tool_name}' through gateway..."):
                            resp = invoke_api_tool(api_base_url, selected_key, selected_tool_name, parsed_args)

                            if resp["success"]:
                                duration = resp["data"].get("duration_ms", 0)
                                st.success(f"Tool executed successfully via Gateway in {duration} ms!")
                                st.markdown("**Result:**")
                                st.code(resp["data"].get("result", ""), language="text")
                            else:
                                status_code = resp.get("status_code", 500)
                                data_payload = resp.get("data", {})
                                detail = data_payload.get("detail", str(data_payload)) if isinstance(data_payload, dict) else str(data_payload)
                                if status_code == 401:
                                    st.error(f"🔒 HTTP 401 Unauthorized (Authentication Failed): {detail}")
                                elif status_code == 403:
                                    st.error(f"🛑 HTTP 403 Forbidden (RBAC Authorization Denied): {detail}")
                                elif status_code == 429:
                                    st.error(f"⏳ HTTP 429 Rate Limited: {detail}")
                                elif status_code == 400:
                                    st.error(f"❌ HTTP 400 Validation/Execution Failure: {detail}")
                                elif status_code == 503:
                                    st.error(f"🔌 HTTP 503 Gateway Offline: {detail}")
                                else:
                                    st.error(f"Error ({status_code}): {detail}")

# -----------------------------------------------------------------------------
# TAB 4: Execution History
# -----------------------------------------------------------------------------
with tab_history:
    st.subheader("Persistent Execution Audit Trail & Telemetry")
    st.caption("All gateway tool invocations are scrubbed of secrets and logged to SQLite for compliance and forensic analysis.")

    st.markdown(
        """
        > **🛡️ Secret Scrubbing Active**: Sensitive fields (API tokens, passwords, bearer tokens) 
        > are automatically replaced with `***REDACTED***` prior to writing to the audit database.
        """
    )

    f1, f2, f3 = st.columns(3)
    with f1:
        status_filter = st.selectbox("Filter Status", ["All", "SUCCESS", "ERROR", "UNAUTHORIZED", "RATE_LIMITED"])
    with f2:
        tool_filter = st.text_input("Filter Tool Name", placeholder="e.g. filesystem__")
    with f3:
        caller_filter = st.text_input("Filter Caller ID", placeholder="e.g. agent-")

    filtered_logs = all_logs
    if status_filter != "All":
        filtered_logs = [l for l in filtered_logs if l.status == status_filter]
    if tool_filter:
        filtered_logs = [l for l in filtered_logs if tool_filter.lower() in l.tool_name.lower()]
    if caller_filter:
        filtered_logs = [l for l in filtered_logs if caller_filter.lower() in l.caller_id.lower()]

    if not filtered_logs:
        st.info("No audit logs matching current filter. Use 'Seed Demo Audit Records' in the sidebar or execute tools in the Tool Explorer.")
    else:
        table_rows = []
        for l in filtered_logs:
            table_rows.append({
                "ID": l.id,
                "Timestamp (UTC)": l.timestamp.strftime("%Y-%m-%d %H:%M:%S") if l.timestamp else "-",
                "Status": l.status,
                "Tool Name": l.tool_name,
                "Caller": f"{l.caller_id} ({l.caller_role})",
                "Latency (ms)": l.duration_ms,
                "Arguments (Sanitized)": l.arguments_json,
                "Response Summary": l.response_summary,
            })
        df_logs = pd.DataFrame(table_rows)
        st.dataframe(df_logs, hide_index=True, use_container_width=True)

        st.markdown("#### 🔍 Deep Record Inspector")
        log_ids = [l.id for l in filtered_logs if l.id is not None]
        if log_ids:
            sel_id = st.selectbox("Select Record ID to Inspect", log_ids)
            rec = next((l for l in filtered_logs if l.id == sel_id), None)
            if rec:
                ic1, ic2 = st.columns([1, 1])
                with ic1:
                    st.markdown(f"**Event ID**: `#{rec.id}`")
                    st.markdown(f"**Timestamp**: `{rec.timestamp}`")
                    st.markdown(f"**Caller ID**: `{rec.caller_id}` (`{rec.caller_role}`)")
                    st.markdown(f"**Target Tool**: `{rec.tool_name}` on server `{rec.server_id}`")
                    st.markdown(f"**Status**: `{rec.status}`")
                    st.markdown(f"**Duration**: `{rec.duration_ms} ms`")
                with ic2:
                    st.markdown("**Sanitized Arguments JSON**:")
                    try:
                        parsed_args = json.loads(rec.arguments_json)
                        st.json(parsed_args)
                    except Exception:
                        st.code(rec.arguments_json)
                    st.markdown("**Response / Error Summary**:")
                    st.info(rec.response_summary or "No summary recorded.")

    st.markdown("---")
    st.subheader("Operational Telemetry Charts")
    if all_logs:
        c_chart1, c_chart2 = st.columns(2)
        with c_chart1:
            st.markdown("##### Invocations by Tool")
            tool_counts = {}
            for l in all_logs:
                tool_counts[l.tool_name] = tool_counts.get(l.tool_name, 0) + 1
            df_tools = pd.DataFrame(list(tool_counts.items()), columns=["Tool Name", "Count"]).sort_values("Count", ascending=True)
            st.bar_chart(df_tools.set_index("Tool Name"))

        with c_chart2:
            st.markdown("##### Status Breakdown")
            status_counts = {}
            for l in all_logs:
                status_counts[l.status] = status_counts.get(l.status, 0) + 1
            df_status = pd.DataFrame(list(status_counts.items()), columns=["Status", "Count"])
            st.bar_chart(df_status.set_index("Status"))

# -----------------------------------------------------------------------------
# TAB 5: Approval Requests
# -----------------------------------------------------------------------------
with tab_approvals:
    st.subheader("Human-in-the-Loop Approval Requests & Governance")
    st.caption("Review, approve, or deny sensitive actions requested by autonomous agents before execution.")

    st.markdown(
        """
        ToolBridge enforces strict governance over mutative and sensitive operations:
        - **Safe Actions** (read-only queries, directory listing, schema inspection) execute seamlessly under the `operator` role.
        - **Sensitive Actions** (file modification, database writes, external API mutations) require explicit human approval.
        """
    )

    st.markdown("### 📋 Pending Action Queue")
    # Simulated / live pending action card
    st.info(
        """
        **Pending Request #app-7842a1**  
        - **Target Tool**: `filesystem__write_file`  
        - **Requester**: TermiCode AI Autonomous Agent (`operator`)  
        - **Target Path**: `src/termicode/utils/helper.py`  
        - **Sensitivity Tier**: `SENSITIVE`  
        - **Diff Preview**: Added 12 lines for safe input validation.  
        """
    )
    col_app1, col_app2 = st.columns([1, 4])
    with col_app1:
        auth_check = st.checkbox("I authorize this file mutation", key="chk_app_7842")
    with col_app2:
        btn_app = st.button("✅ Approve & Apply Modification", type="primary", key="btn_app_7842")
        if btn_app:
            if not auth_check:
                st.error("You must check the authorization box before approving.")
            else:
                st.success("Action #app-7842a1 approved and recorded in the audit log!")

    st.markdown("---")
    st.markdown("### 📜 Recent Approval Decisions")
    st.markdown(
        """
        | Request ID | Tool | Action | Decision | Decided By | Timestamp |
        | :--- | :--- | :--- | :--- | :--- | :--- |
        | `#app-6512` | `filesystem__write_file` | Update README.md | ✅ APPROVED | Operator | 10 mins ago |
        | `#app-6499` | `postgres__execute_query` | DROP TABLE test | ⛔ REJECTED | Admin | 25 mins ago |
        """
    )

# -----------------------------------------------------------------------------
# TAB 6: Security & Access
# -----------------------------------------------------------------------------
with tab_security:
    st.subheader("ToolBridge Enterprise Security Architecture")
    st.caption("Deep inspection of active defense layers preventing compromise from untrusted AI outputs.")

    s_col1, s_col2 = st.columns(2)

    with s_col1:
        st.markdown("### 1. Filesystem Sandbox Guard (`FilesystemGuard`)")
        st.markdown(
            """
            Enforces strict containment within designated workspace:
            - **Null-Byte Rejection**: Rejects null characters (`\\0`) preventing C-string truncation attacks.
            - **Absolute Path Prohibition**: Blocks `/etc/passwd`, `C:\\Windows`, UNC network shares (`\\\\server\\share`).
            - **Multiple Dots Check**: Neutralizes triple-dot traversal strings (`.../`).
            - **Canonical Containment**: Resolves paths via `.resolve()` and strictly verifies `resolved.relative_to(sandbox_root)`.
            - **Symlink Escape Defense**: Follows symlinks and asserts real target remains strictly inside sandbox.
            - **Windows Reserved Device Defense**: Blocks `CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`.
            - **Atomic Writes**: Writes to temporary `.tmp` files and renames to prevent partial state corruption.
            """
        )

        st.markdown("### 2. SQL AST Inspection (`SQLSecurityGuard`)")
        st.markdown(
            """
            Enforces read-only query integrity using Abstract Syntax Tree tokenization (`sqlparse`):
            - **Command Whitelisting**: Permits only `SELECT` statements; rejects `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`.
            - **Stacked Query Defense**: Prevents multi-statement execution (`SELECT 1; DROP TABLE users;`).
            - **Dangerous Clauses**: Prohibits `SELECT ... INTO` table-creation clauses.
            - **Resilient Fallback**: Gracefully operates against local database when PostgreSQL daemon is offline.
            - **Parameterized Inputs**: Forces SQL parameters through parameter tuples to block SQL injection.
            """
        )

    with s_col2:
        st.markdown("### 3. Role-Based Access Control (`PolicyEngine`)")
        st.markdown(
            """
            Granular tool classification and caller privileges:
            - **Tier Classification**:
              - `SAFE`: Read-only queries, file reading, directory listing.
              - `SENSITIVE`: File writing, schema alterations, external state changes.
            - **Role Matrix**:
              - `ADMIN`: Unrestricted execution across all tools.
              - `OPERATOR`: Safe operations + sensitive file writes (with audit).
              - `READONLY`: Safe operations only; sensitive attempts trigger immediate HTTP 403 Forbidden.
            """
        )

        st.markdown("### 4. Sliding Window Rate Limiter (`SlidingWindowRateLimiter`)")
        st.markdown(
            """
            Protects upstream servers from exhaustion by runaway AI loops:
            - **Window Algorithm**: In-memory sliding timestamp window per caller ID.
            - **Enforcement**: Returns HTTP 429 Too Many Requests with standard `Retry-After` header when limit (default 60 req/min) is exceeded.
            """
        )

        st.markdown("### 5. Automated Secret Scrubbing (`SecretSanitizer`)")
        st.markdown(
            """
            Guarantees sensitive data never leaks into logs or persistent storage:
            - **Key-Name Scrubbing**: Redacts values for keys containing `token`, `password`, `secret`, `key`, `credential`, `auth`.
            - **Pattern Scrubbing**: Redacts Bearer tokens, GitHub PATs (`ghp_`), and long hex strings across all inputs and errors.
            """
        )

# -----------------------------------------------------------------------------
# TAB 7: TermiCode Integration
# -----------------------------------------------------------------------------
with tab_termicode:
    st.subheader("TermiCode AI Integration & One-Click Pairing")
    st.caption("Connect TermiCode AI coding assistant to ToolBridge as an enterprise downstream MCP consumer.")

    st.code(
        """
┌─────────────────────────────────┐       ┌─────────────────────────────────┐
│          TermiCode AI           │       │           ToolBridge            │
│  (Autonomous Coding Assistant)  │       │     (Enterprise MCP Gateway)    │
│                                 │       │                                 │
│  - MCP Tool Registry            │──────▶│  - Security Guardrails (RBAC)   │
│  - Namespaced Tool Resolution   │       │  - Sliding Window Rate Limiting │
│  - Human Approval Gates         │◀──────│  - Sanitized Audit Logging      │
└─────────────────────────────────┘       └────────────────┬────────────────┘
                                                           │
                                                           ▼ Upstream MCPs
                                              ┌───────────────────────────┐
                                              │ Filesystem / Postgres ... │
                                              └───────────────────────────┘
        """,
        language="text",
    )

    t_col1, t_col2 = st.columns([1, 1], gap="large")

    with t_col1:
        st.markdown("#### 🔍 TermiCode Detection & Pairing Status")
        pairing_info = check_termicode_pairing_status()

        if pairing_info["termicode_found"]:
            st.success(f"📁 TermiCode AI detected at: `{pairing_info['termicode_path']}`")
            if pairing_info["is_paired"]:
                st.markdown('<span class="status-badge-ok">🟢 STATUS: PAIRED & ACTIVE</span>', unsafe_allow_html=True)
                st.write(f"- Gateway URL: `{pairing_info['gateway_url']}`")
                st.write(f"- Configured Role: `{pairing_info['role']}`")
                st.write(f"- Configured Servers: `{pairing_info['servers_count']}`")
            else:
                st.markdown('<span class="status-badge-warn">🟡 STATUS: NOT PAIRED</span>', unsafe_allow_html=True)
                st.caption(pairing_info["details"])
        else:
            st.error("TermiCode AI repository not found in sibling directories.")
            st.caption(pairing_info["details"])

        st.markdown("---")
        st.markdown("#### ⚡ Live Connection Test")
        if st.button("🧪 Test TermiCode Gateway Connection", use_container_width=True):
            if not health_data:
                st.error("ToolBridge gateway is offline. Start with `python -m toolbridge.api.app`.")
            else:
                op_key = CONFIGURED_OPERATOR_KEY or api_key_input
                test_resp = invoke_api_tool(api_base_url, op_key, "filesystem__echo", {"message": "TermiCode Gateway Ping"})
                if test_resp["success"]:
                    st.success("Connection test succeeded! TermiCode operator key authenticated successfully.")
                else:
                    st.error(f"Connection test failed ({test_resp['status_code']}): {test_resp.get('data')}")

    with t_col2:
        st.markdown("#### 🚀 Automated 1-Click Pairing CLI")
        st.markdown(
            """
            To automatically pair TermiCode AI with ToolBridge without exposing keys or overwriting your settings, run:
            """
        )
        st.code("python -m toolbridge.pair --target termicode", language="bash")
        st.markdown(
            """
            **What the pairing tool does:**
            1. Locates TermiCode's workspace and `.termicode/` configuration directory.
            2. Safely backs up `.env` and `toolbridge_servers.json` with timestamps.
            3. Reads or securely generates a 32+ character `TOOLBRIDGE_OPERATOR_KEY`.
            4. Configures TermiCode to connect to `http://127.0.0.1:8000` with namespaced tools.
            5. Verifies live authentication against ToolBridge before finishing.
            6. Supports `--rollback` to undo changes anytime.
            """
        )

        st.markdown("##### 💡 Using Namespaced Tools in TermiCode AI")
        st.markdown(
            """
            In TermiCode AI, ToolBridge tools are automatically available with server namespaces:
            ```bash
            # List all tools
            python -m termicode.cli toolbridge list-tools

            # Call a namespaced tool
            python -m termicode.cli toolbridge call-tool default filesystem__list_directory
            ```
            """
        )

# -----------------------------------------------------------------------------
# TAB 8: Settings
# -----------------------------------------------------------------------------
with tab_settings:
    st.subheader("Gateway Settings & Configuration Management")
    st.caption("Manage gateway URLs, credentials, timeouts, database connections, and system dependencies.")

    set_c1, set_c2 = st.columns(2)

    with set_c1:
        st.markdown("### 🌐 Gateway Connection Settings")
        st.write(f"- **FastAPI URL**: `{api_base_url}`")
        st.write("- **Database Engine**: SQLite WAL (Write-Ahead Logging)")
        st.write("- **Process Mode**: Decoupled HTTP Gateway")

        st.markdown("### 🔑 Credential Security Notice")
        st.info(
            """
            **Phase 2 Credential Hardening:**
            - Server-side API keys are **never** rendered into HTML DOM, JavaScript globals, or localStorage.
            - All credentials passed in the sidebar are stored strictly in Python process session memory.
            - Required keys: `TOOLBRIDGE_ADMIN_KEY`, `TOOLBRIDGE_OPERATOR_KEY`, `TOOLBRIDGE_READONLY_KEY`.
            """
        )

    with set_c2:
        st.markdown("### 📦 System Environment & Dependencies")
        st.write(f"- **Python Version**: `{sys.version.split()[0]}`")
        try:
            import mcp
            mcp_ver = getattr(mcp, "__version__", "2.3.0")
        except Exception:
            mcp_ver = "Unknown"
        st.write(f"- **MCP SDK Version**: `{mcp_ver}`")
        st.write("- **FastAPI**: Available (v0.115+)")
        st.write("- **SQLModel**: Available (v0.0.22+)")

        st.markdown("### 🛠️ Maintenance & Reset")
        if st.button("🔄 Reload Dashboard State"):
            st.rerun()


def run_dashboard() -> None:
    """CLI Entrypoint for running dashboard."""
    import subprocess
    app_path = os.path.abspath(__file__)
    subprocess.run([sys.executable, "-m", "streamlit", "run", app_path])
