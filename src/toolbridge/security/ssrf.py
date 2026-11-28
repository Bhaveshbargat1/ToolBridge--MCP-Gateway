"""SSRF (Server-Side Request Forgery) protection and endpoint validation for HTTP transports."""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
from urllib.parse import urlparse

logger = logging.getLogger("toolbridge.security.ssrf")

METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "instance-data",
    "metadata",
}


class SSRFProtectionError(ValueError):
    """Raised when an upstream endpoint violates SSRF security policies."""
    pass


def is_local_allowed() -> bool:
    """Check if loopback and private networks are permitted via environment."""
    return os.environ.get("TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS", "false").strip().lower() in ("true", "1", "yes")


def validate_ip_address(
    ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    allow_local: bool | None = None,
) -> None:
    """Validate a single IP address against SSRF policies.

    Enforces cloud metadata restrictions, RFC 6052 IPv6 NAT64 handling,
    and private/loopback/link-local restrictions.
    """
    permit_local = is_local_allowed() if allow_local is None else allow_local

    if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        try:
            ip_obj = ipaddress.ip_address(str(ip).strip())
        except ValueError as e:
            raise SSRFProtectionError(f"Invalid IP address '{ip}': {e}") from e
    else:
        ip_obj = ip

    # Handle IPv6 NAT64 translation prefix (RFC 6052: 64:ff9b::/96)
    # where Python flags the prefix as is_reserved, but the embedded 32 bits represent IPv4.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
        ipv4_int = int(ip_obj) & 0xFFFFFFFF
        ip_obj = ipaddress.IPv4Address(ipv4_int)

    # Cloud metadata IP 169.254.169.254 is unconditionally forbidden
    if str(ip_obj) == "169.254.169.254":
        raise SSRFProtectionError("Access to cloud metadata address 169.254.169.254 is forbidden.")

    if not permit_local:
        if ip_obj.is_loopback:
            raise SSRFProtectionError(
                f"Endpoint resolves to loopback address '{ip_obj}'. "
                f"Set TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true to allow local testing."
            )
        if ip_obj.is_private:
            raise SSRFProtectionError(
                f"Endpoint resolves to private network address '{ip_obj}'. "
                f"Internal/private network access is disabled by policy."
            )
        if ip_obj.is_link_local:
            raise SSRFProtectionError(f"Endpoint resolves to link-local address '{ip_obj}'.")
        if ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise SSRFProtectionError(f"Endpoint resolves to reserved/special address '{ip_obj}'.")


def validate_endpoint_url(url: str, allow_local: bool | None = None) -> None:
    """Validate that an endpoint URL adheres to transport security policies.

    Policy:
    - Remote upstream endpoints must use HTTPS.
    - Plain HTTP is permitted for localhost development only when explicitly enabled.
    - Private network endpoints must follow explicit development policy.
    - Cloud metadata addresses are always blocked.
    """
    if not url or not isinstance(url, str):
        raise SSRFProtectionError("Endpoint URL cannot be empty.")

    try:
        parsed = urlparse(url.strip())
    except Exception as e:
        raise SSRFProtectionError(f"Malformed endpoint URL: {e}") from e

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFProtectionError(f"Disallowed URL scheme '{scheme}'. Only 'http' and 'https' are permitted.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFProtectionError("Endpoint URL must include a valid hostname or IP address.")

    # Check known cloud metadata hostnames
    if hostname in METADATA_HOSTS:
        raise SSRFProtectionError(f"Access to cloud metadata host '{hostname}' is strictly prohibited.")

    permit_local = is_local_allowed() if allow_local is None else allow_local

    # Resolve hostname to all associated IP addresses
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SSRFProtectionError(f"Unable to resolve hostname '{hostname}': {e}") from e

    if not addr_info:
        raise SSRFProtectionError(f"No IP address records found for hostname '{hostname}'.")

    is_all_loopback = True
    for item in addr_info:
        ip_str = item[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as e:
            raise SSRFProtectionError(f"Invalid IP address resolved '{ip_str}': {e}") from e

        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)

        if not ip_obj.is_loopback:
            is_all_loopback = False

        validate_ip_address(ip_obj, allow_local=permit_local)

    # Enforce HTTP vs HTTPS transport policy:
    # Public (remote) endpoints must always use HTTPS. Plain HTTP is rejected for public endpoints.
    # HTTP is permitted for local development (loopback and private networks) only when explicitly enabled.
    if scheme == "http":
        is_local_endpoint = (
            hostname in ("localhost", "127.0.0.1", "::1")
            or is_all_loopback
            or all(
                (
                    ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF).is_private
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in ipaddress.IPv6Network("64:ff9b::/96")
                    else ip_obj.is_private or ip_obj.is_loopback
                )
                for ip_obj in (ipaddress.ip_address(item[4][0]) for item in addr_info)
            )
        )
        if not is_local_endpoint:
            raise SSRFProtectionError(
                f"Remote upstream endpoint '{hostname}' must use HTTPS. "
                f"Plain HTTP is rejected for public endpoints."
            )
        if not permit_local:
            raise SSRFProtectionError(
                f"Local HTTP endpoint '{hostname}' requires TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true."
            )
