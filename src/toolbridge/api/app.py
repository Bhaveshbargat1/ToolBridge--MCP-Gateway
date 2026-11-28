"""FastAPI Application factory for ToolBridge Management Service."""
from __future__ import annotations

import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn

from toolbridge.api.routes import assistant, audit, health, servers, tools
from toolbridge.assistant.service import AssistantService
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.servers import get_all_server_entities, save_server_entity, seed_default_servers_if_empty
from toolbridge.db.session import get_session, init_db
from toolbridge.models.server import TransportType, UpstreamServerConfig
from toolbridge.router.dispatcher import ToolRouter
from toolbridge.security.guards.filesystem import resolve_sandbox_root
from toolbridge.security.rate_limiter import RateLimitExceededError, SlidingWindowRateLimiter

logger = logging.getLogger("toolbridge.api")


def validate_startup_credentials() -> None:
    """Validate that required role API keys are set and meet security requirements.

    Fails startup immediately if required credentials are missing, too short, or use
    known insecure placeholders. Never prints actual secrets in logs or exceptions.
    """
    required_keys = ("TOOLBRIDGE_ADMIN_KEY", "TOOLBRIDGE_OPERATOR_KEY", "TOOLBRIDGE_READONLY_KEY")
    missing = [k for k in required_keys if not os.environ.get(k, "").strip()]

    if missing:
        error_msg = (
            f"Startup Error: Missing required API keys in environment: {', '.join(missing)}.\n"
            f"ToolBridge requires all three role keys to be defined (minimum 32 characters each):\n"
            f"  - TOOLBRIDGE_ADMIN_KEY\n"
            f"  - TOOLBRIDGE_OPERATOR_KEY\n"
            f"  - TOOLBRIDGE_READONLY_KEY\n"
            f"Please configure them in your .env file or export them in your environment before starting the server.\n"
            f"Example (generate secure keys with `python -c \"import secrets; print(secrets.token_hex(32))\"`):\n"
            f"  TOOLBRIDGE_ADMIN_KEY=<secure-32-char-key>\n"
            f"  TOOLBRIDGE_OPERATOR_KEY=<secure-32-char-key>\n"
            f"  TOOLBRIDGE_READONLY_KEY=<secure-32-char-key>"
        )
        logger.critical(f"Startup failed: Missing required API keys: {', '.join(missing)}")
        raise RuntimeError(error_msg)

    from toolbridge.api.auth import get_configured_api_keys

    try:
        get_configured_api_keys()
    except ValueError as e:
        logger.critical("Startup failed: Configured API keys failed validation.")
        raise RuntimeError(
            f"Startup Error: Insecure or invalid API key configuration: {e}\n"
            f"All role keys (TOOLBRIDGE_ADMIN_KEY, TOOLBRIDGE_OPERATOR_KEY, TOOLBRIDGE_READONLY_KEY) "
            f"must be at least 32 characters long and not use predictable placeholders."
        ) from e


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    # 0. Enforce API key configuration at startup - fail fast if missing or insecure
    validate_startup_credentials()

    logger.info("Initializing ToolBridge Management Service & Database...")
    await init_db()

    # Load persistent upstream configurations from database into registry
    registry: ServerRegistry = app.state.registry
    manager: MCPClientManager = app.state.client_manager

    try:
        async with get_session() as session:
            # If registry already has pre-configured servers (e.g., custom test fixture injections), persist them
            pre_existing = await registry.get_all_servers()
            if pre_existing:
                for s in pre_existing:
                    await save_server_entity(session, s.config)

            await seed_default_servers_if_empty(session)
            entities = await get_all_server_entities(session)
            for entity in entities:
                try:
                    existing = await registry.get_server(entity.id)
                    if not existing:
                        await registry.register_server(entity.to_config())
                except Exception as ent_err:
                    logger.warning(f"Failed to load upstream config '{entity.id}': {ent_err}")
    except Exception as db_err:
        logger.warning(f"Failed to query upstream servers from DB during startup: {db_err}")

    # Fallback if registry is empty
    servers = await registry.get_all_servers()
    if not servers:
        fs_sandbox = str(resolve_sandbox_root())
        await registry.register_server(UpstreamServerConfig(
            id="filesystem",
            name="Sandboxed Filesystem Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": fs_sandbox},
        ))
        await registry.register_server(UpstreamServerConfig(
            id="postgres",
            name="PostgreSQL Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.postgres.server"],
        ))
        await registry.register_server(UpstreamServerConfig(
            id="github",
            name="GitHub Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.github.server"],
            env={"GITHUB_PERSONAL_ACCESS_TOKEN": os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN", "")},
        ))

    logger.info("Booting upstream MCP server connections...")
    try:
        await manager.connect_all()
    except Exception as e:
        logger.warning(f"Initial upstream connect_all warning: {e}")

    yield

    logger.info("Shutting down ToolBridge Management Service...")
    await manager.disconnect_all()


def create_app(
    registry: ServerRegistry | None = None,
    client_manager: MCPClientManager | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    """Create and configure the FastAPI Management application."""
    reg = registry or ServerRegistry()
    mgr = client_manager or MCPClientManager(registry=reg)
    rt = ToolRouter(client_manager=mgr, registry=reg)
    limiter = rate_limiter or SlidingWindowRateLimiter(max_requests_per_minute=60)

    app = FastAPI(
        title="ToolBridge Management API",
        version="1.0.0",
        description="Enterprise MCP Gateway Management and Audit API",
        lifespan=lifespan,
    )

    # Store shared singletons on app state
    asst_service = AssistantService(registry=reg, router=rt, client_manager=mgr)
    app.state.registry = reg
    app.state.client_manager = mgr
    app.state.router = rt
    app.state.rate_limiter = limiter
    app.state.assistant_service = asst_service

    # CORS Configuration
    allowed_origins_env = os.environ.get(
        "TOOLBRIDGE_CORS_ORIGINS",
        "http://127.0.0.1,http://localhost,http://127.0.0.1:8000,http://localhost:8000",
    )
    allowed_origins = [o.strip() for o in allowed_origins_env.split(",") if o.strip()]
    has_wildcard = "*" in allowed_origins or not allowed_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins if allowed_origins else ["*"],
        allow_origin_regex=r"^https://.*\.onrender\.com$",
        allow_credentials=not has_wildcard,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Request Logging Middleware (strictly avoids logging headers, credentials or secrets)
    @app.middleware("http")
    async def request_logging_middleware(request: Request, call_next):
        start_time = time.perf_counter()
        method = request.method
        path = request.url.path
        client_ip = request.client.host if request.client else "unknown"

        logger.info(f"Incoming HTTP request: {method} {path} from {client_ip}")
        try:
            response = await call_next(request)
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.info(
                f"Completed HTTP request: {method} {path} -> {response.status_code} "
                f"({duration_ms:.2f}ms)"
            )
            return response
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.error(
                f"Failed HTTP request: {method} {path} -> {type(e).__name__} ({duration_ms:.2f}ms)"
            )
            raise

    # Exception Handlers
    @app.exception_handler(RateLimitExceededError)
    async def rate_limit_handler(request: Request, exc: RateLimitExceededError):
        return JSONResponse(
            status_code=429,
            content={"detail": str(exc), "retry_after_seconds": exc.retry_after},
            headers={"Retry-After": str(int(exc.retry_after))},
        )

    # Include API Routers
    app.include_router(health.router)
    app.include_router(servers.router)
    app.include_router(tools.router)
    app.include_router(audit.router)
    app.include_router(assistant.router)

    # Mount Static Web App Frontend
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    if os.path.exists(static_dir):
        from fastapi.responses import HTMLResponse
        from fastapi.staticfiles import StaticFiles

        app.mount("/static", StaticFiles(directory=static_dir), name="static")

        index_path = os.path.join(static_dir, "index.html")
        cached_index_html: str | None = None
        if os.path.exists(index_path):
            try:
                with open(index_path, "r", encoding="utf-8") as f:
                    cached_index_html = f.read()
            except Exception:
                cached_index_html = None

        @app.get("/", include_in_schema=False, response_class=HTMLResponse)
        async def serve_index():
            content = cached_index_html
            if content is None:
                try:
                    with open(index_path, "r", encoding="utf-8") as f:
                        content = f.read()
                except Exception:
                    return HTMLResponse(content="<h1>ToolBridge Web Control Center</h1>", status_code=200)

            # Security Control: In accordance with Phase 2 Credential Hardening,
            # NEVER inject server-side credentials or dev keys into HTML, scripts, or client DOM.
            return HTMLResponse(content=content, media_type="text/html")

    return app


app = create_app()


def main() -> None:
    """Run the management API server."""
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass

    # Fail fast if required credentials are not configured or invalid
    validate_startup_credentials()

    host = os.environ.get("TOOLBRIDGE_API_HOST", "127.0.0.1")
    port_str = os.environ.get("PORT") or os.environ.get("TOOLBRIDGE_API_PORT", "8000")
    port = int(port_str)
    ssl_keyfile = os.environ.get("TOOLBRIDGE_SSL_KEYFILE")
    ssl_certfile = os.environ.get("TOOLBRIDGE_SSL_CERTFILE")
    uvicorn.run(
        "toolbridge.api.app:app",
        host=host,
        port=port,
        reload=False,
        ssl_keyfile=ssl_keyfile,
        ssl_certfile=ssl_certfile,
    )


if __name__ == "__main__":
    main()
