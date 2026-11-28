"""Transport-level SSRF defense, connection-level DNS pinning, and redirect validation."""
from __future__ import annotations

import logging
import socket
from typing import Any, Iterable
import httpcore2._backends.anyio
from httpcore2._backends.base import SOCKET_OPTION, AsyncNetworkStream
import httpx2
from mcp.shared._httpx_utils import MCP_DEFAULT_SSE_READ_TIMEOUT, MCP_DEFAULT_TIMEOUT

from toolbridge.security.ssrf import (
    SSRFProtectionError,
    is_local_allowed,
    validate_endpoint_url,
    validate_ip_address,
)

logger = logging.getLogger("toolbridge.security.transport")


class SSRFProtectedNetworkBackend(httpcore2._backends.anyio.AnyIOBackend):
    """Network backend that enforces DNS validation and binds sockets to validated IP literals.

    Guarantees that socket creation is bound to an IP that passed SSRF validation at the
    exact moment of connection, eliminating TOCTOU DNS rebinding vulnerabilities.
    Also verifies the socket's actual OS-reported peer address.
    """

    def __init__(self, allow_local: bool = False) -> None:
        self.allow_local = allow_local

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        permit_local = self.allow_local

        # 1. Resolve DNS at the exact moment of connection
        try:
            addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise SSRFProtectionError(f"Unable to resolve upstream hostname '{host}': {e}") from e

        if not addr_info:
            raise SSRFProtectionError(f"No IP address records found for hostname '{host}'.")

        # 2. Check every resolved IP address against SSRF policies and pick first permitted IP
        validated_ip: str | None = None
        for item in addr_info:
            ip_str = item[4][0]
            try:
                validate_ip_address(ip_str, allow_local=permit_local)
                if validated_ip is None:
                    validated_ip = ip_str
            except SSRFProtectionError as exc:
                # If any resolved IP is cloud metadata, immediately abort
                if "169.254.169.254" in str(exc) or "metadata" in str(exc).lower():
                    raise
                # In production (allow_local=False), if any resolved IP is private/loopback,
                # reject immediately to defeat split-horizon or rebinding attacks
                if not permit_local:
                    raise

        if not validated_ip:
            raise SSRFProtectionError(f"No permitted IP addresses found for upstream host '{host}'.")

        # 3. Connect TCP socket directly to the validated IP literal.
        # This prevents any subsequent DNS resolution from occurring in the OS/network stack.
        stream: AsyncNetworkStream = await super().connect_tcp(
            host=validated_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

        # 4. Verify actual OS-reported socket peername
        server_addr = stream.get_extra_info("server_addr")
        if server_addr and len(server_addr) >= 1:
            connected_peer_ip = str(server_addr[0])
            try:
                validate_ip_address(connected_peer_ip, allow_local=permit_local)
            except SSRFProtectionError as exc:
                await stream.aclose()
                raise SSRFProtectionError(
                    f"Connection aborted: Verified peer IP '{connected_peer_ip}' violates SSRF policy ({exc})."
                ) from exc

        return stream


class SSRFProtectedTransport(httpx2.AsyncHTTPTransport):
    """Async HTTP transport enforcing connection-level SSRF defense and redirect validation."""

    def __init__(self, allow_local: bool | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.allow_local = is_local_allowed() if allow_local is None else allow_local
        self._pool._network_backend = SSRFProtectedNetworkBackend(allow_local=self.allow_local)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        # Pre-validate request target URL
        validate_endpoint_url(str(request.url), allow_local=self.allow_local)

        response = await super().handle_async_request(request)

        # Inspect and validate redirects before they can be followed
        if response.is_redirect and "location" in response.headers:
            location_str = response.headers["location"]
            target_url = str(request.url.join(location_str))
            try:
                validate_endpoint_url(target_url, allow_local=self.allow_local)
            except SSRFProtectionError as exc:
                await response.aclose()
                raise SSRFProtectionError(
                    f"Redirect to disallowed URL '{target_url}' blocked: {exc}"
                ) from exc

        return response


def create_secure_mcp_http_client(
    headers: dict[str, str] | None = None,
    timeout: httpx2.Timeout | None = None,
    auth: httpx2.Auth | None = None,
    allow_local: bool | None = None,
) -> httpx2.AsyncClient:
    """Create an httpx2.AsyncClient configured with connection-level SSRF and DNS rebinding defense."""
    if timeout is None:
        timeout = httpx2.Timeout(MCP_DEFAULT_TIMEOUT, read=MCP_DEFAULT_SSE_READ_TIMEOUT)

    permit_local = is_local_allowed() if allow_local is None else allow_local
    transport = SSRFProtectedTransport(allow_local=permit_local)

    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "transport": transport,
    }
    if headers is not None:
        kwargs["headers"] = headers
    if auth is not None:
        kwargs["auth"] = auth

    return httpx2.AsyncClient(**kwargs)
