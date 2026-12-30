import os

ROOT = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(ROOT, "..", "output")

REQUEST_TIMEOUT = 10
USER_AGENT = "WebProbe/1.0 (Authorized Security Assessment)"
MAX_URLS = 5000
RATE_LIMIT_DELAY = 0.5

os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(os.path.join(ROOT, "..", "output"), exist_ok=True)

# Scan profiles: module sets and intensity. "quick" is light/read-only metadata;
# "normal" adds injection-candidate analysis; "deep" adds endpoint extraction.
SCAN_PROFILES = {
    "quick": {
        "modules": ["headers", "tls", "waf"],
        "payload_depth": "low",
        "paths_depth": "low",
        "description": "Headers, TLS and WAF only (no injection analysis)",
    },
    "normal": {
        "modules": ["sqli", "xss", "headers", "tls", "waf", "js", "forms", "openapi"],
        "payload_depth": "normal",
        "paths_depth": "normal",
        "description": "Candidate analysis + JS/form/OpenAPI inventory",
    },
    "deep": {
        "modules": ["sqli", "xss", "headers", "tls", "waf", "paths", "js", "forms", "openapi", "subdomains", "urls"],
        "payload_depth": "deep",
        "paths_depth": "deep",
        "description": "Full passive inventory + candidate analysis + subdomain/URL discovery",
    },
}

# Which modules the "--all" flag enables.
ALL_MODULES = ["sqli", "xss", "headers", "tls", "waf", "paths", "js", "forms", "openapi", "subdomains", "urls"]

# Common spec locations probed by the OpenAPI module.
OPENAPI_PATHS = [
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger/v1/swagger.json",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/openapi.json", "/swagger-ui/index.json",
]

# Common JS entry probes when the page has no script tags we can fetch.

