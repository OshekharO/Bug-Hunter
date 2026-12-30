"""HTTP security header checks."""
from .. import core

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS",
    "Content-Security-Policy": "Missing CSP",
    "X-Content-Type-Options": "Missing MIME protection",
    "X-Frame-Options": "Missing clickjacking protection",
    "Referrer-Policy": "Missing Referrer Policy",
    "Permissions-Policy": "Missing Permissions Policy",
}


def check_headers(session, url, verbose=False):
    url = core.normalize_url(url)
    result = {"host": url, "status_code": None, "missing": [], "present": [], "error": None}
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        result["status_code"] = r.status_code
        headers_lower = {k.lower(): v for k, v in r.headers.items()}
        for header, desc in SECURITY_HEADERS.items():
            if header.lower() in headers_lower:
                result["present"].append(header)
            else:
                result["missing"].append({"header": header, "description": desc})
    except Exception as exc:
        result["error"] = str(exc)
    return result
