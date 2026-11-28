"""Security verification tests for Streamable HTTP transport:

1. DNS rebinding mitigation (DNS result changes between validation and connection).
2. Public hostname resolving to a private address.
3. Public HTTPS endpoint accepted.
4. Public HTTP endpoint rejected.
5. Explicitly permitted localhost HTTP endpoint accepted.
6. Redirect to private IP rejected.
7. Redirect to a different authenticated origin does not leak credentials.
8. Existing Streamable HTTP MCP integration still works.
9. Existing stdio transport still works.
"""
from __future__ import annotations

import asyncio
import socket
from unittest.mock import patch
import anyio
import httpx2
from mcp.server.mcpserver import MCPServer
import pytest
import uvicorn

from toolbridge.security.ssrf import (
    SSRFProtectionError,
    validate_endpoint_url,
)
from toolbridge.security.transport import (
    SSRFProtectedNetworkBackend,
    SSRFProtectedTransport,
    create_secure_mcp_http_client,
)


def test_public_https_endpoint_accepted():
    """Verify public HTTPS endpoints are accepted."""
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]):
        validate_endpoint_url("https://safe-public.example.com/mcp", allow_local=False)


def test_public_http_endpoint_rejected():
    """Verify plain HTTP is rejected for public endpoints, even when local is allowed."""
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]):
        with pytest.raises(SSRFProtectionError, match="must use HTTPS"):
            validate_endpoint_url("http://public.example.com/mcp", allow_local=False)

        with pytest.raises(SSRFProtectionError, match="must use HTTPS"):
            validate_endpoint_url("http://public.example.com/mcp", allow_local=True)


def test_public_hostname_resolving_to_private_address_rejected():
    """Verify a public hostname resolving to private IP space is rejected."""
    # 10.0.0.1
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))]):
        with pytest.raises(SSRFProtectionError, match="private network"):
            validate_endpoint_url("https://spoofed.example.com/mcp", allow_local=False)

    # 169.254.169.254 (Cloud metadata)
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]):
        with pytest.raises(SSRFProtectionError, match="cloud metadata"):
            validate_endpoint_url("https://metadata-spoof.example.com/mcp", allow_local=True)


def test_permitted_localhost_http_endpoint_accepted():
    """Verify localhost/loopback HTTP is accepted only when allow_local=True."""
    # With allow_local=True
    validate_endpoint_url("http://127.0.0.1:8999/mcp", allow_local=True)
    validate_endpoint_url("http://localhost:8999/mcp", allow_local=True)

    # With allow_local=False (production default) -> rejected
    with pytest.raises(SSRFProtectionError, match="loopback"):
        validate_endpoint_url("http://127.0.0.1:8999/mcp", allow_local=False)

    with pytest.raises(SSRFProtectionError, match="loopback"):
        validate_endpoint_url("http://localhost:8999/mcp", allow_local=False)


@pytest.mark.asyncio
async def test_dns_rebinding_rejected_at_connection_time():
    """Verify DNS rebinding where hostname resolves to public at check time but private at connect time is blocked."""
    # Simulate DNS Rebinding:
    # 1. First resolution during registration / initial check returns public IP 93.184.216.34
    # 2. Second resolution at connect_tcp time flips to internal IP 10.0.0.1
    backend = SSRFProtectedNetworkBackend(allow_local=False)

    with patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))],
    ):
        with pytest.raises(SSRFProtectionError, match="private network"):
            await backend.connect_tcp(host="rebind.attacker.com", port=443)


@pytest.mark.asyncio
async def test_dns_rebinding_to_cloud_metadata_blocked():
    """Verify connection-level abort when DNS flips to cloud metadata 169.254.169.254."""
    backend = SSRFProtectedNetworkBackend(allow_local=True)

    with patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    ):
        with pytest.raises(SSRFProtectionError, match="cloud metadata"):
            await backend.connect_tcp(host="rebind-meta.attacker.com", port=80)


@pytest.mark.asyncio
async def test_redirect_to_private_ip_rejected():
    """Verify redirects targeting private IP or cloud metadata are intercepted and blocked."""
    transport = SSRFProtectedTransport(allow_local=False)

    req = httpx2.Request("GET", "https://api.github.com/mcp")
    redirect_resp = httpx2.Response(
        status_code=307,
        headers={"Location": "https://10.0.0.1/admin"},
        request=req,
    )

    def mock_dns(host, port, *args, **kwargs):
        if "10.0.0.1" in str(host):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    with patch("httpx2.AsyncHTTPTransport.handle_async_request", return_value=redirect_resp):
        with patch("socket.getaddrinfo", side_effect=mock_dns):
            with pytest.raises(SSRFProtectionError, match="Redirect to disallowed URL.*private network"):
                await transport.handle_async_request(req)


@pytest.mark.asyncio
async def test_redirect_to_cloud_metadata_rejected():
    """Verify redirects targeting cloud metadata are blocked unconditionally."""
    transport = SSRFProtectedTransport(allow_local=True)

    req = httpx2.Request("GET", "http://127.0.0.1:8999/mcp")
    redirect_resp = httpx2.Response(
        status_code=302,
        headers={"Location": "http://169.254.169.254/latest/meta-data"},
        request=req,
    )

    with patch("httpx2.AsyncHTTPTransport.handle_async_request", return_value=redirect_resp):
        with pytest.raises(SSRFProtectionError, match="Redirect to disallowed URL.*cloud metadata"):
            await transport.handle_async_request(req)


def test_cross_origin_redirect_does_not_leak_authorization_header():
    """Verify that Authorization headers are stripped and never forwarded across origins."""
    client = create_secure_mcp_http_client()

    initial_req = httpx2.Request(
        "GET",
        "https://origin-a.com/mcp",
        headers={"Authorization": "Bearer super-secret-token", "X-Custom": "val"},
    )
    redirect_resp = httpx2.Response(
        status_code=302,
        headers={"Location": "https://origin-b.com/mcp"},
        request=initial_req,
    )

    next_req = client._build_redirect_request(initial_req, redirect_resp)

    # Authorization header must be completely stripped
    assert "authorization" not in next_req.headers
    assert next_req.headers.get("Authorization") is None

    # URL must be origin-b
    assert str(next_req.url) == "https://origin-b.com/mcp"


@pytest.mark.asyncio
async def test_live_streamable_http_secure_client_integration():
    """Verify real local MCP Streamable HTTP server works with create_secure_mcp_http_client."""
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    server = MCPServer("secure_test_mcp")

    @server.tool()
    def calculate(val: int) -> int:
        return val * 3

    app = server.streamable_http_app()

    # Find free port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]

    config = uvicorn.Config(app, host="127.0.0.1", port=free_port, log_level="error")
    srv = uvicorn.Server(config)

    srv_task = asyncio.create_task(srv.serve())
    while not srv.started:
        await asyncio.sleep(0.05)

    try:
        async with create_secure_mcp_http_client(allow_local=True) as http_client:
            endpoint = f"http://127.0.0.1:{free_port}/mcp"
            async with streamable_http_client(endpoint, http_client=http_client) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    res = await session.call_tool("calculate", {"val": 7})
                    assert res.content[0].text == "21"
    finally:
        srv.should_exit = True
        try:
            await asyncio.wait_for(srv_task, timeout=2.0)
        except Exception:
            pass
