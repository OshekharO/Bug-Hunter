"""Common public path discovery."""
COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env", "/admin",
    "/login", "/api", "/swagger", "/openapi.json", "/graphql",
    "/backup", "/config", "/debug", "/actuator", "/server-status",
    "/phpinfo.php", "/wp-login.php", "/.well-known/security.txt",
]


def check_paths(session, base_url, verbose=False):
    from urllib.parse import urljoin
    findings = []
    for path in COMMON_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = session.get(url, timeout=10, allow_redirects=False)
            if r.status_code in (200, 301, 302, 403, 401):
                findings.append({
                    "path": path,
                    "url": url,
                    "status": r.status_code,
                    "content_length": len(r.content),
                })
        except Exception as exc:
            if verbose:
                print(f"  [paths] {path}: {exc}")
    return findings
