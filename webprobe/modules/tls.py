"""TLS certificate and configuration inspection."""
import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse


def check_tls(url, verbose=False):
    parsed = urlparse(url if "://" in url else "https://" + url)
    host = parsed.hostname
    port = parsed.port or 443
    result = {"host": host, "port": port, "valid": False, "issuer": None,
              "subject": None, "not_before": None, "not_after": None,
              "days_remaining": None, "protocol": None, "error": None}
    if parsed.scheme != "https":
        result["error"] = "Not an HTTPS URL"
        return result
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["protocol"] = ssock.version()
                result["valid"] = True
                result["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                result["subject"] = dict(x[0] for x in cert.get("subject", []))
                nb = cert.get("notBefore")
                na = cert.get("notAfter")
                result["not_before"] = nb
                result["not_after"] = na
                if na:
                    expiry = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
                    result["days_remaining"] = (expiry - datetime.utcnow()).days
    except Exception as exc:
        result["error"] = str(exc)
        result["valid"] = False
    return result
