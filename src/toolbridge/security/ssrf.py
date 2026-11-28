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


def validate_endpoint_url(url: str, allow_local: bool | None = None) -> None:
    """Validate that an endpoint URL uses HTTP/HTTPS and does not target forbidden IP spaces.

    Validates resolved IP addresses to protect against private network probing and cloud
    metadata service exfiltration.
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

    for item in addr_info:
        sockaddr = item[4]
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as e:
            raise SSRFProtectionError(f"Invalid IP address resolved '{ip_str}': {e}") from e

        # Handle IPv6 NAT64 translation prefix (RFC 6052: 64:ff9b::/96)
        # where Python flags the prefix as is_reserved, but the embedded 32 bits represent IPv4.
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
            ipv4_int = int(ip_obj) & 0xFFFFFFFF
            ip_obj = ipaddress.IPv4Address(ipv4_int)

        # Always block cloud metadata IP
        if str(ip_obj) == "169.254.169.254":
            raise SSRFProtectionError("Access to cloud metadata address 169.254.169.254 is forbidden.")

        if not permit_local:
            if ip_obj.is_loopback:
                raise SSRFProtectionError(
                    f"Endpoint resolves to loopback address '{ip_str}'. "
                    f"Set TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS=true to allow local testing."
                )
            if ip_obj.is_private:
                raise SSRFProtectionError(
                    f"Endpoint resolves to private network address '{ip_str}'. "
                    f"Internal/private network access is disabled by policy."
                )
            if ip_obj.is_link_local:
                raise SSRFProtectionError(f"Endpoint resolves to link-local address '{ip_str}'.")
            if ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified:
                raise SSRFProtectionError(f"Endpoint resolves to reserved/special address '{ip_str}'.")
