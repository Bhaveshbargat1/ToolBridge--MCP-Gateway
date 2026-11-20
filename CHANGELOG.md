# ToolBridge Enterprise MCP Gateway Changelog

All notable changes to ToolBridge will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-11-16

### Added
- **TLS Termination & Network Security:**
  - Configurable native TLS parameters (`TOOLBRIDGE_SSL_KEYFILE`, `TOOLBRIDGE_SSL_CERTFILE`) in `main()`.
  - Strict CORS origin allowlist configuration via `TOOLBRIDGE_CORS_ORIGINS`.
  - Comprehensive unit and integration tests in `tests/security/test_tls_and_cors.py`.
- **Packaging & Production Docker:**
  - Containerization via `Dockerfile` with non-root security context.
  - Multi-service deployment via top-level `docker-compose.yml`.
  - Explicit `requirements.txt` and `requirements-dev.txt`.
- **Documentation:**
  - `SECURITY.md` covering RBAC, SQL guard, filesystem sandboxing, and reporting.
  - `LIMITATIONS.md` outlining process models, clustering, and SQLite thresholds.
  - Interactive AI client integration cards in Web UI and Streamlit Dashboard.

### Changed
- Bumped version to `v1.0.0` across `pyproject.toml`, `src/toolbridge/__init__.py`, and FastAPI application metadata.

---

## [0.9.0] - UX & Dashboard Polish

### Added
- Interactive "Connecting AI Clients: TermiCode AI & MCP" helper cards.
- Full ARIA accessibility landmarks across HTML dashboard and Streamlit interface.
- Request logging middleware with automatic credential and header masking.

---

## [0.5.0] - Gateway Strengthening & Upstream Integrations

### Added
- Dedicated `/health` probe endpoint.
- Built-in `echo` test tool for rapid ping verification.
- Sandboxed Filesystem, PostgreSQL with SQL Guard, and GitHub upstream MCP servers.
- Role-based API key authentication (`admin`, `operator`, `readonly`).
