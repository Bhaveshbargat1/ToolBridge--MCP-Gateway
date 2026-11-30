# ToolBridge — Enterprise MCP Gateway

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/release/python-3120/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115.0-009688.svg)](https://fastapi.tiangolo.com/)
[![Tests](https://img.shields.io/badge/tests-286%20passed-brightgreen.svg)]()

A zero-trust **Model Context Protocol (MCP) Gateway** that multiplexes multiple upstream MCP servers (`filesystem`, `postgres`, `github`, and custom `stdio` / `streamable_http` servers) behind a single authenticated REST API and Control Center.

## Live Demo
- **Gateway Control Center:** https://toolbridge-mcp-gateway.onrender.com/
- **Swagger API Docs:** https://toolbridge-mcp-gateway.onrender.com/docs
- **Readiness Probe:** https://toolbridge-mcp-gateway.onrender.com/health/ready
- **Public Read-Only Demo Key:** `tb_3aNNQ-GvT5yzfoimuxRUJqu4ot5L7vKJ0TTO_1DtB0g`
  - Click **Keys Set** → paste into **Readonly Key** → select **Role: Readonly** to load all **13 MCP tools**, run **DB Query** / **List Files**, and test **SQLi Block**, **Traversal Block**, and **RBAC 403** enforcement.

## Key Security & Architecture Features
- **RBAC & Auth:** 3 scoped roles (`admin`, `operator`, `readonly`) enforced via `X-API-Key` / `Authorization: Bearer`.
- **Pre-Flight Guards:** JSON Schema validation, AST-level SQL injection blocking, and sandboxed filesystem path traversal protection.
- **Transport & Secret Security:** SSRF & DNS-rebinding defense for HTTP upstreams, Fernet encryption at rest, sliding-window rate limiting, and secret-scrubbed SQLite WAL audit logs.
- **13 Built-in Tools:** `filesystem` (7), `postgres` (3), and `github` (3).

## Quickstart (Local)
```bash
git clone https://github.com/Bhaveshbargat1/ToolBridge--MCP-Gateway.git
cd ToolBridge--MCP-Gateway
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1 | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt && pip install -e .
copy .env.example .env
```

Start the Gateway & Dashboard:
```bash
python -m toolbridge.api.app                        # Gateway at http://127.0.0.1:8000
streamlit run src/toolbridge/dashboard/app.py       # Dashboard at http://127.0.0.1:8501
```

## Verification
```bash
pytest -q      # 286 passed
ruff check .   # All checks passed
```

## Documentation
- [Security Architecture](SECURITY.md) • [Deployment Guide](DEPLOYMENT_RENDER.md) • [TermiCode Integration](INTEGRATION.md) • [Persistent Config](docs/PERSISTENT_CONFIGURATION.md) • [Limitations](LIMITATIONS.md)
