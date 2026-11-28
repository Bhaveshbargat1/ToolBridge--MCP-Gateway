"""Unit tests for SSRF protection and URL validation in ToolBridge."""
import pytest

from toolbridge.security.ssrf import SSRFProtectionError, validate_endpoint_url


def test_valid_public_https_url():
    # Valid domain that resolves to public IP via HTTPS
    validate_endpoint_url("https://api.github.com/mcp", allow_local=False)


def test_public_http_rejected():
    # Public domain over plain HTTP must be rejected
    with pytest.raises(SSRFProtectionError, match="must use HTTPS"):
        validate_endpoint_url("http://example.com/mcp", allow_local=False)

    # Even with allow_local=True, public endpoints cannot use plain HTTP
    with pytest.raises(SSRFProtectionError, match="must use HTTPS"):
        validate_endpoint_url("http://example.com/mcp", allow_local=True)


def test_empty_or_malformed_url():
    with pytest.raises(SSRFProtectionError, match="Endpoint URL cannot be empty"):
        validate_endpoint_url("", allow_local=False)

    with pytest.raises(SSRFProtectionError, match="Endpoint URL cannot be empty"):
        validate_endpoint_url(None, allow_local=False)  # type: ignore

    with pytest.raises(SSRFProtectionError, match="Endpoint URL must include a valid hostname"):
        validate_endpoint_url("http://:8080/mcp", allow_local=False)


def test_disallowed_schemes():
    for scheme in ["ftp://example.com/mcp", "file:///etc/passwd", "gopher://example.com", "ws://example.com"]:
        with pytest.raises(SSRFProtectionError, match="Disallowed URL scheme"):
            validate_endpoint_url(scheme, allow_local=False)


def test_cloud_metadata_hosts_blocked_always():
    for host in ["169.254.169.254", "metadata.google.internal", "instance-data", "metadata"]:
        with pytest.raises(SSRFProtectionError, match="cloud metadata"):
            validate_endpoint_url(f"http://{host}/latest/meta-data/", allow_local=True)

        with pytest.raises(SSRFProtectionError, match="cloud metadata"):
            validate_endpoint_url(f"http://{host}/latest/meta-data/", allow_local=False)


def test_loopback_blocked_by_default():
    with pytest.raises(SSRFProtectionError, match="loopback"):
        validate_endpoint_url("http://127.0.0.1:8000/mcp", allow_local=False)

    with pytest.raises(SSRFProtectionError, match="loopback"):
        validate_endpoint_url("http://localhost:8000/mcp", allow_local=False)


def test_loopback_allowed_when_explicitly_permitted():
    # When allow_local=True, loopback is accepted for testing/dev
    validate_endpoint_url("http://127.0.0.1:8000/mcp", allow_local=True)
    validate_endpoint_url("http://localhost:8000/mcp", allow_local=True)


def test_private_networks_blocked_by_default():
    # 10.0.0.0/8
    with pytest.raises(SSRFProtectionError, match="private network|loopback"):
        validate_endpoint_url("http://10.0.0.1:8080/mcp", allow_local=False)

    # 192.168.0.0/16
    with pytest.raises(SSRFProtectionError, match="private network|loopback"):
        validate_endpoint_url("http://192.168.1.1:8080/mcp", allow_local=False)

    # 172.16.0.0/12
    with pytest.raises(SSRFProtectionError, match="private network|loopback"):
        validate_endpoint_url("http://172.16.0.1:8080/mcp", allow_local=False)


def test_private_networks_allowed_when_explicitly_permitted():
    validate_endpoint_url("http://10.0.0.1:8080/mcp", allow_local=True)
    validate_endpoint_url("http://192.168.1.1:8080/mcp", allow_local=True)


def test_ipv6_nat64_handling():
    # NAT64 address with private IPv4 (10.0.0.1 -> 0x0a000001) should be blocked when allow_local=False
    # 64:ff9b::a00:1
    import socket
    from unittest.mock import patch

    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::a00:1", 80))]):
        with pytest.raises(SSRFProtectionError, match="private network|loopback"):
            validate_endpoint_url("http://nat64-private.test/mcp", allow_local=False)

    # NAT64 address with public IPv4 (20.207.73.85 -> 0x14cf4955) should pass via HTTPS
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::14cf:4955", 443))]):
        validate_endpoint_url("https://nat64-public.test/mcp", allow_local=False)

