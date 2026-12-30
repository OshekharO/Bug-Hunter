"""Static endpoint analysis (no network requests): flags parameter/path heuristics.

A candidate is a prioritization signal for authorized manual review, not proof.
"""
from urllib.parse import urlparse, parse_qs

SQLI_PARAMETERS = {
    "id", "user_id", "account_id", "order_id", "product_id",
    "category_id", "search", "query", "filter", "sort", "where",
}
XSS_PARAMETERS = {
    "q", "query", "search", "message", "name", "comment",
    "redirect", "return", "next", "url", "callback",
}
SENSITIVE_PATHS = [
    "/admin", "/administrator", "/dashboard", "/backup", "/config",
    "/.env", "/debug", "/internal", "/private", "/swagger",
    "/openapi.json", "/graphql", "/api/docs", "/actuator",
    "/phpmyadmin", "/phpMyAdmin", "/wp-admin", "/wp-login",
    "/manager", "/console", "/jenkins", "/jmx-console", "/web-console",
    "/.git", "/.svn", "/.hg", "/.htaccess", "/.htpasswd",
    "/server-status", "/server-info", "/.well-known",
]
SENSITIVE_EXTENSIONS = [
    ".bak", ".old", ".orig", ".tmp", ".temp", ".save",
    ".log", ".sql", ".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z",
    ".config", ".env", ".ini", ".yml", ".yaml", ".json", ".xml",
    ".htpasswd", ".passwd", ".pem", ".key", ".crt", ".cer",
    ".db", ".sqlite", ".sqlite3", ".mdb", ".dbf",
]


def analyze_endpoint(url):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    findings = {
        "url": url,
        "host": parsed.hostname,
        "parameters": list(params.keys()),
        "sqli_candidates": [],
        "xss_candidates": [],
        "sensitive_endpoint": False,
        "api_endpoint": False,
    }
    for parameter in params:
        key = parameter.lower()
        if key in SQLI_PARAMETERS:
            findings["sqli_candidates"].append(key)
        if key in XSS_PARAMETERS:
            findings["xss_candidates"].append(key)
    path = parsed.path.lower()
    matched_sensitive = []
    for item in SENSITIVE_PATHS:
        if item.lower() in path:
            matched_sensitive.append(item)
    # Sensitive file extensions in the path (exposed backup/config/source files)
    for ext in SENSITIVE_EXTENSIONS:
        if path.endswith(ext.lower()):
            matched_sensitive.append(ext)
    findings["sensitive_endpoint"] = bool(matched_sensitive)
    findings["sensitive_matched"] = matched_sensitive
    findings["api_endpoint"] = (
        path.startswith("/api/")
        or "/graphql" in path
        or path.endswith("/openapi.json")
        or path.endswith("/swagger.json")
    )
    return findings


def analyze_all(urls):
    return [analyze_endpoint(u) for u in urls]
