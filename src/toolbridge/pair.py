"""Automated One-Click Pairing CLI for ToolBridge and TermiCode AI.

Usage:
    python -m toolbridge.pair --target termicode [--path <path_to_termicode>] [--force] [--rollback]

Securely discovers, authenticates, and pairs TermiCode AI with ToolBridge without
exposing credentials, silently overwriting configurations, or adding external bloatware.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logger = logging.getLogger("toolbridge.pair")


def mask_secret(secret: str | None) -> str:
    """Mask a sensitive key for display without leaking secret entropy."""
    if not secret:
        return "<none>"
    s = secret.strip()
    if len(s) <= 8:
        return "********"
    return f"{s[:6]}...{s[-4:]} ({len(s)} chars)"


def find_toolbridge_root() -> Path:
    """Locate the ToolBridge gateway repository root."""
    return Path(__file__).resolve().parents[2]


def find_termicode_root(explicit_path: str | None = None) -> Path | None:
    """Locate the TermiCode AI repository root directory."""
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path).resolve())

    env_path = os.environ.get("TERMICODE_PATH")
    if env_path:
        candidates.append(Path(env_path).resolve())

    tb_root = find_toolbridge_root()
    # Sibling directory check
    candidates.append((tb_root.parent / "Termicode AI").resolve())
    candidates.append((tb_root.parent / "termicode").resolve())
    candidates.append(Path.cwd().resolve())

    for c in candidates:
        if c.exists() and (c / "src" / "termicode").exists():
            return c
        if c.exists() and (c / "pyproject.toml").exists():
            try:
                content = (c / "pyproject.toml").read_text(encoding="utf-8")
                if "termicode" in content.lower():
                    return c
            except Exception:
                pass
    return None


def read_toolbridge_credentials(tb_root: Path) -> dict[str, str]:
    """Read or safely generate required ToolBridge keys from active environment or .env file."""
    keys: dict[str, str] = {}
    tb_env_file = tb_root / ".env"

    if tb_env_file.exists():
        for line in tb_env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                k_clean = k.strip()
                v_clean = v.strip().strip("'\"")
                if k_clean in ("TOOLBRIDGE_ADMIN_KEY", "TOOLBRIDGE_OPERATOR_KEY", "TOOLBRIDGE_READONLY_KEY"):
                    keys[k_clean] = v_clean

    # Fallback to os.environ
    for k in ("TOOLBRIDGE_ADMIN_KEY", "TOOLBRIDGE_OPERATOR_KEY", "TOOLBRIDGE_READONLY_KEY"):
        if not keys.get(k) and os.environ.get(k):
            keys[k] = os.environ[k].strip()

    # If operator key is missing, generate a strong random 32-character key
    if not keys.get("TOOLBRIDGE_OPERATOR_KEY") or len(keys["TOOLBRIDGE_OPERATOR_KEY"]) < 32:
        operator_key = secrets.token_hex(32)
        keys["TOOLBRIDGE_OPERATOR_KEY"] = operator_key
        # Append to ToolBridge .env if exists
        if tb_env_file.exists():
            with open(tb_env_file, "a", encoding="utf-8") as f:
                f.write(f"\nTOOLBRIDGE_OPERATOR_KEY={operator_key}\n")
        else:
            admin_key = keys.get("TOOLBRIDGE_ADMIN_KEY") or secrets.token_hex(32)
            readonly_key = keys.get("TOOLBRIDGE_READONLY_KEY") or secrets.token_hex(32)
            keys["TOOLBRIDGE_ADMIN_KEY"] = admin_key
            keys["TOOLBRIDGE_READONLY_KEY"] = readonly_key
            tb_env_file.write_text(
                f"# ToolBridge Generated Secrets\n"
                f"TOOLBRIDGE_ADMIN_KEY={admin_key}\n"
                f"TOOLBRIDGE_OPERATOR_KEY={operator_key}\n"
                f"TOOLBRIDGE_READONLY_KEY={readonly_key}\n"
                f"TOOLBRIDGE_API_HOST=127.0.0.1\n"
                f"TOOLBRIDGE_API_PORT=8000\n",
                encoding="utf-8",
            )
        try:
            os.chmod(tb_env_file, 0o600)
        except Exception:
            pass

    return keys


def backup_file(file_path: Path) -> Path:
    """Create a timestamped backup of the given file."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = file_path.with_name(f"{file_path.name}.bak.{timestamp}")
    shutil.copy2(file_path, backup_path)
    return backup_path


def rollback_termicode_config(tc_root: Path) -> bool:
    """Restore the most recent .env.bak.* and servers.json.bak.* backups."""
    rolled_back = False

    # Find latest .env backup
    env_backups = sorted(tc_root.glob(".env.bak.*"), key=os.path.getmtime, reverse=True)
    if env_backups:
        latest_env = env_backups[0]
        shutil.copy2(latest_env, tc_root / ".env")
        print(f"[OK] Restored .env from backup: {latest_env.name}")
        rolled_back = True
    else:
        print("[WARN] No .env backups found to restore.")

    # Find latest servers.json backup
    tc_dir = tc_root / ".termicode"
    server_backups = sorted(tc_dir.glob("toolbridge_servers.json.bak.*"), key=os.path.getmtime, reverse=True)
    if server_backups:
        latest_srv = server_backups[0]
        shutil.copy2(latest_srv, tc_dir / "toolbridge_servers.json")
        print(f"[OK] Restored toolbridge_servers.json from backup: {latest_srv.name}")
        rolled_back = True

    return rolled_back


def update_termicode_env(
    tc_env_file: Path,
    api_url: str,
    operator_key: str,
    force: bool = False,
) -> bool:
    """Non-destructively configure ToolBridge settings in TermiCode's .env file."""
    lines: list[str] = []
    existing_key: str | None = None

    if tc_env_file.exists():
        lines = tc_env_file.read_text(encoding="utf-8").splitlines()
        for l in lines:
            if re.match(r"^\s*TERMICODE_TOOLBRIDGE_API_KEY\s*=", l):
                val = l.split("=", 1)[1].strip().strip("'\"")
                if val:
                    existing_key = val

    if existing_key and existing_key != operator_key and not force:
        print(f"[PROMPT] Existing TERMICODE_TOOLBRIDGE_API_KEY detected: {mask_secret(existing_key)}")
        resp = input("Replace existing key with current ToolBridge operator key? [y/N]: ").strip().lower()
        if resp not in ("y", "yes"):
            print("[INFO] Pairing cancelled by user. Existing configuration preserved.")
            return False

    # Create timestamped backup
    if tc_env_file.exists():
        bak = backup_file(tc_env_file)
        print(f"[OK] Backed up existing TermiCode .env to: {bak.name}")

    # Build target updates
    target_vars = {
        "TERMICODE_TOOLBRIDGE_ENABLED": "true",
        "TERMICODE_TOOLBRIDGE_API_URL": api_url,
        "TERMICODE_TOOLBRIDGE_API_KEY": f'"{operator_key}"',
        "TERMICODE_TOOLBRIDGE_ROLE": "operator",
        "TERMICODE_TOOLBRIDGE_TIMEOUT_SECONDS": "30.0",
    }

    updated_keys = set()
    new_lines = []

    for line in lines:
        matched = False
        for var_name, var_val in target_vars.items():
            if re.match(rf"^\s*{var_name}\s*=", line):
                new_lines.append(f"{var_name}={var_val}")
                updated_keys.add(var_name)
                matched = True
                break
        if not matched:
            new_lines.append(line)

    # Append any keys that weren't present
    remaining = [k for k in target_vars if k not in updated_keys]
    if remaining:
        new_lines.append("")
        new_lines.append("# ToolBridge Enterprise MCP Gateway Integration (Automated Pairing)")
        for k in remaining:
            new_lines.append(f"{k}={target_vars[k]}")

    tc_env_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    try:
        os.chmod(tc_env_file, 0o600)
    except Exception:
        pass

    return True


def update_termicode_server_json(
    tc_root: Path,
    api_url: str,
    operator_key: str,
) -> None:
    """Update TermiCode's .termicode/toolbridge_servers.json configuration file."""
    tc_dir = tc_root / ".termicode"
    tc_dir.mkdir(parents=True, exist_ok=True)
    json_path = tc_dir / "toolbridge_servers.json"

    if json_path.exists():
        backup_file(json_path)

    servers_dict: dict[str, Any] = {}
    if json_path.exists():
        try:
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and "servers" in parsed:
                servers_dict = dict(parsed["servers"])
        except Exception:
            servers_dict = {}

    servers_dict["default"] = {
        "name": "default",
        "url": api_url,
        "token": operator_key,
    }

    json_path.write_text(json.dumps({"servers": servers_dict}, indent=2), encoding="utf-8")


def test_toolbridge_connection(api_url: str, operator_key: str) -> tuple[bool, str]:
    """Perform live health and tool discovery verification against ToolBridge."""
    test_url = f"{api_url.rstrip('/')}/api/v1/tools"
    req = Request(
        test_url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ToolBridge-Pairing-CLI/1.0",
            "X-API-Key": operator_key,
        },
        method="GET",
    )
    try:
        with urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            tools = data.get("tools", [])
            return True, f"Connection verified! {len(tools)} namespaced tools discovered."
    except HTTPError as err:
        return False, f"Authentication failed (HTTP {err.code}): {err.reason}"
    except URLError:
        return False, f"ToolBridge is currently offline at {api_url}."


def run_pairing(
    target: str = "termicode",
    explicit_path: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    rollback: bool = False,
) -> int:
    """Execute the end-to-end pairing workflow."""
    print("=" * 65)
    print("  ToolBridge Gateway <-> TermiCode AI Automated Pairing CLI")
    print("=" * 65)

    tb_root = find_toolbridge_root()
    tc_root = find_termicode_root(explicit_path)

    if not tc_root:
        print("[ERROR] Could not automatically locate TermiCode AI directory.")
        print("Please provide the path explicitly using:")
        print("  python -m toolbridge.pair --target termicode --path <path_to_termicode>")
        return 1

    print(f"ToolBridge Directory: {tb_root}")
    print(f"TermiCode Directory:  {tc_root}")

    if rollback:
        print("\n[ACTION] Rolling back TermiCode configuration to previous backup...")
        success = rollback_termicode_config(tc_root)
        return 0 if success else 1

    # 1. Read / Generate Operator Key
    tb_keys = read_toolbridge_credentials(tb_root)
    operator_key = tb_keys.get("TOOLBRIDGE_OPERATOR_KEY")
    if not operator_key or len(operator_key) < 32:
        print("[ERROR] Failed to obtain valid 32+ character TOOLBRIDGE_OPERATOR_KEY.")
        return 1

    api_host = os.environ.get("TOOLBRIDGE_API_HOST", "127.0.0.1")
    api_port = os.environ.get("TOOLBRIDGE_API_PORT", "8000")
    api_url = f"http://{api_host}:{api_port}"

    print(f"\n[CONFIG] ToolBridge Target URL: {api_url}")
    print(f"[CONFIG] Assigned Operator Key: {mask_secret(operator_key)}")

    if dry_run:
        print("\n[DRY-RUN] Proposed modifications:")
        print(f"  - Target file: {tc_root / '.env'}")
        print("    TERMICODE_TOOLBRIDGE_ENABLED=true")
        print(f"    TERMICODE_TOOLBRIDGE_API_URL={api_url}")
        print(f"    TERMICODE_TOOLBRIDGE_API_KEY={mask_secret(operator_key)}")
        print("    TERMICODE_TOOLBRIDGE_ROLE=operator")
        print(f"  - Target file: {tc_root / '.termicode' / 'toolbridge_servers.json'}")
        print("    default.token=<OPERATOR_KEY>")
        print("[DRY-RUN] No files were modified.")
        return 0

    # 2. Update TermiCode .env
    print("\n[ACTION] Updating TermiCode .env configuration...")
    tc_env = tc_root / ".env"
    ok = update_termicode_env(tc_env, api_url, operator_key, force=force)
    if not ok:
        return 1
    print(f"[OK] Updated {tc_env.name} with operator credentials.")

    # 3. Update TermiCode toolbridge_servers.json
    print("[ACTION] Updating TermiCode .termicode/toolbridge_servers.json...")
    update_termicode_server_json(tc_root, api_url, operator_key)
    print("[OK] Registered default ToolBridge server in .termicode/toolbridge_servers.json.")

    # 4. Live Verification
    print("\n[ACTION] Verifying live ToolBridge connectivity and authentication...")
    conn_ok, conn_msg = test_toolbridge_connection(api_url, operator_key)
    if conn_ok:
        print(f"[SUCCESS] {conn_msg}")
    else:
        print(f"[NOTICE] {conn_msg}")
        print("Configuration was written successfully, but the gateway backend is currently offline.")
        print("To start ToolBridge, run in your ToolBridge terminal:")
        print("  python -m toolbridge.api.app")

    print("\n" + "=" * 65)
    print("  Pairing Complete!")
    print("=" * 65)
    print("TermiCode AI is now configured to discover and invoke tools via ToolBridge.")
    print("To test from TermiCode CLI, run in your TermiCode workspace:")
    print("  termicode toolbridge list-tools")
    print("  termicode toolbridge call-tool default filesystem__list_directory --yes")
    print("=" * 65)
    return 0


def main() -> None:
    """CLI entrypoint for toolbridge.pair."""
    parser = argparse.ArgumentParser(
        description="Automated One-Click Pairing CLI for ToolBridge and TermiCode AI.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--target",
        default="termicode",
        help="Target assistant project to pair with (default: 'termicode').",
    )
    parser.add_argument(
        "--path",
        default=None,
        help="Explicit path to target project directory.",
    )
    parser.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite existing configuration without prompting.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Display proposed configuration changes without modifying files.",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="Restore previous .env and configuration backups.",
    )

    args = parser.parse_args()
    code = run_pairing(
        target=args.target,
        explicit_path=args.path,
        force=args.force,
        dry_run=args.dry_run,
        rollback=args.rollback,
    )
    sys.exit(code)


if __name__ == "__main__":
    main()
