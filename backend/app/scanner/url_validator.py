
import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}

BLOCKED_HOSTS = {
    "localhost",
    "metadata.google.internal",
}


def is_private_ip(ip: str) -> bool:
    """Return True if an IP is not globally routable."""
    try:
        address = ipaddress.ip_address(ip)
        return not address.is_global
    except ValueError:
        return True


def validate_url(url: str) -> str:
    """
    Validate a public HTTP/HTTPS target URL.

    This is initial validation only.
    HTTP connection-level protections are also required.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty")

    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS are allowed")

    if not parsed.hostname:
        raise ValueError("Missing hostname")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not allowed")

    hostname = parsed.hostname.lower().rstrip(".")

    if hostname in BLOCKED_HOSTS:
        raise ValueError("Blocked hostname")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port")

    if port is not None and port not in ALLOWED_PORTS:
        raise ValueError("Only ports 80 and 443 are allowed")

    try:
        addresses = socket.getaddrinfo(
            hostname,
            port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror:
        raise ValueError("Hostname could not be resolved")

    resolved_ips = {item[4][0] for item in addresses}

    if not resolved_ips:
        raise ValueError("No IP addresses resolved")

    for ip in resolved_ips:
        if is_private_ip(ip):
            raise ValueError(
                "Target resolves to a private or non-public IP"
            )

    return url
