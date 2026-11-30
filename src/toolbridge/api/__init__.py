"""ToolBridge Management API package."""
from __future__ import annotations

from typing import Any

__all__ = ["create_app", "app", "main"]


def __getattr__(name: str) -> Any:
    """Lazily expose FastAPI app symbols without triggering runpy RuntimeWarning."""
    if name in __all__:
        from toolbridge.api import app as app_module

        return getattr(app_module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
