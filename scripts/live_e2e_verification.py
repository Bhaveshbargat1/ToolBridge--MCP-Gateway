"""Real Live End-to-End Verification between TermiCode AI and ToolBridge Enterprise Gateway.

Spawns the real ToolBridge gateway API as an independent process (python -m toolbridge.api.app),
connects upstream MCP servers, and uses TermiCode AI's native client to discover and invoke tools,
verifying response payloads, SQLite audit logging, and RBAC security gates.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any

# Configure paths
TOOLBRIDGE_ROOT = Path(__file__).resolve().parents[1]
TERMICODE_ROOT = TOOLBRIDGE_ROOT.parent / "Termicode AI"

if str(TOOLBRIDGE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(TOOLBRIDGE_ROOT / "src"))
if (TERMICODE_ROOT / "src").exists() and str(TERMICODE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(TERMICODE_ROOT / "src"))

ADMIN_KEY = "tb_adm_live_e2e_verification_secret_key_32_chars"
OPERATOR_KEY = "tb_op_live_e2e_verification_secret_key_32_chars"
READONLY_KEY = "tb_ro_live_e2e_verification_secret_key_32_chars"


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_live_e2e():
    temp_dir = Path(tempfile.mkdtemp(prefix="tb_tc_live_demo_"))
    db_path = temp_dir / "toolbridge_e2e.db"
    sandbox_dir = temp_dir / "filesystem_sandbox"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    test_file = sandbox_dir / "demo_evidence.txt"
    test_content = "CONFIDENTIAL_TOOLBRIDGE_E2E_VERIFICATION_PAYLOAD_2026"
    test_file.write_text(test_content, encoding="utf-8")

    port = get_free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    env["TOOLBRIDGE_ADMIN_KEY"] = ADMIN_KEY
    env["TOOLBRIDGE_OPERATOR_KEY"] = OPERATOR_KEY
    env["TOOLBRIDGE_READONLY_KEY"] = READONLY_KEY
    env["TOOLBRIDGE_SQLITE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    env["TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"] = "true"
    env["FILESYSTEM_SANDBOX_ROOT"] = str(sandbox_dir)
    env["TOOLBRIDGE_API_PORT"] = str(port)
    env["PYTHONPATH"] = str(TOOLBRIDGE_ROOT / "src")

    print("================================================================================")
    print("      TOOLBRIDGE <-> TERMICODE REAL END-TO-END INTEGRATION DEMONSTRATION        ")
    print("================================================================================")
    print(f"[*] ToolBridge Gateway Target: {base_url}")
    print(f"[*] Database Path:             {db_path}")
    print(f"[*] Filesystem Sandbox Root:   {sandbox_dir}")
    print(f"[*] Target Evidence File:      {test_file.name}")
    print(f"[*] Expected Payload Content:  '{test_content}'")
    print()

    # Launch ToolBridge Gateway as a real subprocess
    python_bin = sys.executable
    print(f"[*] Starting ToolBridge Gateway Subprocess ({python_bin} -m toolbridge.api.app)...")
    proc = subprocess.Popen(
        [python_bin, "-m", "toolbridge.api.app"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    import requests

    try:
        # Wait for gateway readiness probe
        print("[*] Waiting for gateway /health/live and /health/ready...")
        start_time = time.perf_counter()
        ready = False
        while time.perf_counter() - start_time < 20.0:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"ToolBridge process exited prematurely with code {proc.returncode}:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            try:
                r = requests.get(f"{base_url}/health/ready", timeout=0.8)
                if r.status_code == 200:
                    ready = True
                    break
                elif r.status_code == 503:
                    # Upstreams still initializing
                    time.sleep(0.3)
                    continue
            except Exception:
                time.sleep(0.2)

        if not ready:
            # Fallback to check liveness
            lr = requests.get(f"{base_url}/health/live", timeout=1.0)
            print(f"[!] Readiness probe pending, liveness probe returned: {lr.status_code}")

        print(f"[OK] Gateway is responsive at {base_url}!")

        # Import TermiCode's native client
        from termicode.tools.toolbridge import (
            ToolBridgeClientStub,
            ToolBridgeConfig,
            ToolBridgeAuthError,
        )

        tc_config = ToolBridgeConfig(
            api_url=base_url,
            api_key=OPERATOR_KEY,
            role="operator",
        )
        tc_client = ToolBridgeClientStub(tc_config)

        # -------------------------------------------------------------
        # 1. Health Probe Check
        # -------------------------------------------------------------
        print("\n================== STEP 1: Health Probes from TermiCode ==================")
        health = tc_client.check_health()
        print(f"TermiCode check_health() response:\n{json.dumps(health, indent=2)}")
        assert health.get("status") in ("alive", "healthy", "ok", "ready")

        # -------------------------------------------------------------
        # 2. Tool Discovery via ToolBridge
        # -------------------------------------------------------------
        print("\n================ STEP 2: Tool Discovery via ToolBridge =================")
        # Give upstreams another second if stdio handshake was finishing
        tools = []
        for _ in range(10):
            tools = tc_client.list_tools()
            if len(tools) > 0:
                break
            time.sleep(0.5)

        print(f"TermiCode discovered {len(tools)} namespaced tools exposed by ToolBridge:")
        tool_names = [t.get("namespaced_name") or t.get("name") for t in tools]
        for name in tool_names:
            print(f"  • {name}")

        assert "filesystem__read_file" in tool_names, f"filesystem__read_file missing in {tool_names}"
        assert "filesystem__list_directory" in tool_names, f"filesystem__list_directory missing in {tool_names}"

        # -------------------------------------------------------------
        # 3. Authorized Tool Invocation from TermiCode
        # -------------------------------------------------------------
        print("\n============= STEP 3: Authorized Tool Invocation from TermiCode =============")
        invoke_payload = {"path": "demo_evidence.txt"}
        print(f"TermiCode executing: invoke_tool('filesystem__read_file', {json.dumps(invoke_payload)})")
        invoke_result = tc_client.invoke_tool("filesystem__read_file", invoke_payload)
        print(f"ToolBridge Response to TermiCode:\n{json.dumps(invoke_result, indent=2)}")

        assert invoke_result.get("status") == "success"
        raw_res = invoke_result.get("result")
        read_text = ""
        if isinstance(raw_res, dict) and "content" in raw_res:
            contents = raw_res["content"]
            if isinstance(contents, list) and len(contents) > 0:
                read_text = contents[0].get("text", "")
        elif isinstance(raw_res, str):
            read_text = raw_res

        print(f"Extracted payload content: '{read_text}'")
        assert test_content in read_text, f"Content mismatch! Expected '{test_content}' in '{read_text}'"
        print("[OK] Verification Confirmed: Data received by TermiCode matches file on disk.")

        # -------------------------------------------------------------
        # 4. Audit Log Verification
        # -------------------------------------------------------------
        print("\n================== STEP 4: SQLite Audit Log Inspection ==================")
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, timestamp, caller_id, caller_role, tool_name, server_id, status, duration_ms, response_summary "
            "FROM audit_logs ORDER BY id DESC LIMIT 5"
        )
        rows = cursor.fetchall()
        print(f"Audit log row count: {len(rows)}")
        for r in rows:
            print(f"  [Audit #{r[0]}] {r[1]} | Role: {r[3]} | Tool: {r[4]} | Upstream: {r[5]} | Status: {r[6]} | Duration: {r[7]:.2f}ms")

        assert len(rows) > 0
        latest = rows[0]
        assert latest[4] == "filesystem__read_file"
        assert latest[6] == "SUCCESS"
        assert latest[3] == "operator"

        # -------------------------------------------------------------
        # 5. Security Enforcement Demonstration
        # -------------------------------------------------------------
        print("\n================ STEP 5: Security Enforcement Demonstration ================")
        # 5a. Unauthenticated / Invalid Key
        print("[Test 5a] Attempting execution with invalid API key (expecting HTTP 401)...")
        unauth_client = ToolBridgeClientStub(
            ToolBridgeConfig(api_url=base_url, api_key="tb_invalid_unauthorized_key_99999999")
        )
        try:
            unauth_client.invoke_tool("filesystem__read_file", invoke_payload)
            raise AssertionError("Security Failure: Request with invalid key was NOT blocked!")
        except ToolBridgeAuthError as err:
            print(f"[OK] Blocked invalid credentials: {err}")

        # 5b. Readonly Role Attempting Destructive Write Tool
        print("\n[Test 5b] Attempting destructive 'filesystem__write_file' with Readonly role (expecting HTTP 403)...")
        ro_client = ToolBridgeClientStub(
            ToolBridgeConfig(api_url=base_url, api_key=READONLY_KEY, role="readonly")
        )
        try:
            ro_client.invoke_tool(
                "filesystem__write_file",
                {"path": "unauthorized_drop.txt", "content": "MALICIOUS_WRITE_ATTEMPT"},
            )
            raise AssertionError("Security Failure: Readonly client executed write_file!")
        except ToolBridgeAuthError as err:
            print(f"[OK] Blocked unauthorized role: {err}")

        # 5c. Inspect SQLite audit trail for security blocks
        cursor.execute(
            "SELECT id, caller_role, tool_name, status, response_summary "
            "FROM audit_logs WHERE status IN ('UNAUTHORIZED', 'BLOCKED', 'ERROR') ORDER BY id DESC LIMIT 5"
        )
        denied_rows = cursor.fetchall()
        print(f"\nAudit Log Security Denials Count: {len(denied_rows)}")
        for dr in denied_rows:
            print(f"  [Denied #{dr[0]}] Role: {dr[1]} | Tool: {dr[2]} | Status: {dr[3]} | Detail: {dr[4]}")
        assert len(denied_rows) > 0

        conn.close()

        print("\n================================================================================")
        print("    DEMONSTRATION COMPLETE: TERMICODE <-> TOOLBRIDGE E2E 100% OPERATIONAL       ")
        print("================================================================================")

    finally:
        # Clean shutdown of gateway process
        print("\n[*] Terminating ToolBridge gateway subprocess...")
        proc.terminate()
        try:
            proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        shutil.rmtree(temp_dir, ignore_errors=True)
        print("[OK] Test environment cleaned up.")


if __name__ == "__main__":
    run_live_e2e()
