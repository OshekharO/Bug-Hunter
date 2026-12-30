#!/usr/bin/env python3
"""
Comprehensive local test suite for WebProbe passive detection modules.

Simulates multiple real-world site profiles on localhost:
  - /secured          : site with full security headers + CSP
  - /waf-site         : site with WAF fingerprint signatures in headers
  - /params           : page with many SQLi/XSS candidate parameters
  - /forms            : page with several forms (login, search, contact)
  - /api              : JSON API with OpenAPI spec at /openapi.json
  - /js               : page with inline + external JS containing endpoints
  - /errors           : 404/500 pages that could cause false positives
  - /redirects        : redirects (not followed by WebProbe)
  - /tls              : page served over plain HTTP (TLS=n/a locally)

Run:  python testsite/full_test_server.py   (port 8080)
Then: python -m webprobe -u http://127.0.0.1:8080/secured --profile deep -v
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
import json

PORT = 9090

# --------------------------------------------------------------------------- #
# Shared templates                                                            #
# --------------------------------------------------------------------------- #
SECURED_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=()",
}

WAF_HEADERS = {
    "CF-RAY": "7a1b2c3d4e5f6a7b",
    "__cfduid": "d7a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
    "X-Sucuri-ID": "12345",
}

SQLI_PARAMS = {"id", "user_id", "account_id", "order_id", "product_id",
               "category_id", "search", "query", "filter", "sort", "where"}
XSS_PARAMS = {"q", "query", "search", "message", "name", "comment",
              "redirect", "return", "next", "url", "callback"}

OPEN_API_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Test Production API", "version": "2.1.0"},
    "servers": [{"url": "https://api.example.com"}],
    "paths": {
        "/api/v1/users": {
            "get": {"summary": "List users",
                    "parameters": [
                        {"name": "id", "in": "query", "required": True, "schema": {"type": "integer"}},
                        {"name": "search", "in": "query", "schema": {"type": "string"}},
                        {"name": "filter", "in": "query", "schema": {"type": "string"}},
                    ]},
            "post": {"summary": "Create user",
                     "parameters": [
                         {"name": "user", "in": "formData", "required": True, "schema": {"type": "string"}},
                         {"name": "pass", "in": "formData", "required": True, "schema": {"type": "string"}},
                     ]},
        },
        "/api/v1/orders": {
            "get": {"summary": "List orders",
                    "parameters": [
                        {"name": "order_id", "in": "query", "required": True, "schema": {"type": "integer"}},
                        {"name": "account_id", "in": "query", "schema": {"type": "integer"}},
                    ]},
        },
        "/api/v1/admin": {
            "get": {"summary": "Admin panel",
                    "parameters": [
                        {"name": "where", "in": "query", "schema": {"type": "string"}},
                    ]},
        },
    },
}

APP_JS = """
// Minified + obfuscated production-style app.js (hex escapes + concat)
var _a="/api";var _b="/v1";var _c=_a+_b;var _d="\\x2fapi\\x2fv1\\x2fusers";var _e=_d+"\\x3fid=";var _f=_d+"\\x2forders";var _g="\\x2fadmin\\x2fdashboard";var _h="\\x2fgraphql";var _i="/openapi.json";var _j="/search\\x3fq=";fetch(_c+"\\x2fusers\\x3fid=1");fetch(_f+"\\x3forder_id=123");var _k=[_d,_f,_g].join("/");var _l=_h;
// API keys / secrets hardcoded in JS (realistic leakage patterns for manual e2e testing;
// committed values are placeholders -- insert real test keys here for local validation)
var STRIPE_KEY="REDACTED_TEST_STRIPE_KEY";
var AWS_KEY="REDACTED_TEST_AWS_KEY";
var API_SECRET="REDACTED_TEST_SECRET";
var ACCESS_TOKEN="REDACTED_TEST_TOKEN";
"""

INDEX_HTML = """<!DOCTYPE html>
<html><head><title>Comprehensive Test Site</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<h1>WebProbe Comprehensive Test Suite</h1>
<p>Simulates real-world secured and vulnerable site profiles.</p>
<ul>
<li><a href="/secured">Secured site (full headers)</a></li>
<li><a href="/waf-site">WAF-fingerprint site</a></li>
<li><a href="/params">SQLi/XSS candidate params</a></li>
<li><a href="/forms">HTML forms</a></li>
<li><a href="/api">JSON API + OpenAPI spec</a></li>
<li><a href="/js">JS endpoint extraction</a></li>
<li><a href="/errors">Error pages (404/500)</a></li>
<li><a href="/redirects">Redirects</a></li>
</ul>
<script src="/app.js"></script>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # quiet output

    def _send(self, code, body, content_type="text/html", extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Server", "TestSuite/1.0")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if isinstance(body, str):
            body = body.encode()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        # Root index
        if path == "/" or path == "/index.html":
            self._send(200, INDEX_HTML)
            return

        # Secured site with full security headers
        if path == "/secured":
            self._send(200, "<html><body>Secured page - all headers present</body></html>",
                       extra_headers=SECURED_HEADERS)
            return

        # WAF fingerprint site
        if path == "/waf-site":
            self._send(200, "<html><body>Behind WAF</body></html>",
                       extra_headers=WAF_HEADERS)
            return

        # SQLi/XSS candidate parameter page (reflects 'q' for XSS testing)
        if path == "/params":
            q = params.get("q", [""])[0]
            body = f"<html><body>Params page. Query: {q}</body></html>"
            self._send(200, body, extra_headers={"X-Content-Type-Options": "nosniff"})
            return

        # Forms page
        if path == "/forms":
            html = """<!DOCTYPE html>
<html><body>
<form action="/login" method="post">
  <input type="text" name="username" placeholder="username">
  <input type="password" name="password" placeholder="password">
  <input type="hidden" name="csrf_token" value="abc123">
  <button type="submit">Sign in</button>
</form>
<form action="/search" method="get">
  <input type="text" name="q" placeholder="search">
  <input type="email" name="email">
  <select name="category">
    <option value="all">All</option>
    <option value="products">Products</option>
  </select>
  <button type="submit">Search</button>
</form>
<form action="/contact" method="post">
  <input type="text" name="name">
  <textarea name="message"></textarea>
  <input type="url" name="url">
  <button type="submit">Contact</button>
</form>
</body></html>"""
            self._send(200, html)
            return

        # JSON API root
        if path == "/api":
            self._send(200, json.dumps({"status": "ok", "version": "2.1.0"}), content_type="application/json")
            return

        # OpenAPI spec
        if path == "/openapi.json":
            self._send(200, json.dumps(OPEN_API_SPEC), content_type="application/json")
            return

        # JS endpoint extraction page
        if path == "/js":
            html = f"""<!DOCTYPE html>
<html><body>
<script>{APP_JS}</script>
<script src="/app.js"></script>
</body></html>"""
            self._send(200, html)
            return

        # External JS asset
        if path == "/app.js":
            self._send(200, APP_JS, content_type="application/javascript")
            return

        if path == "/style.css":
            self._send(200, "body { font-family: sans-serif; }", content_type="text/css")
            return

        # Error pages (could cause false positives if not handled)
        if path == "/errors":
            html = """<!DOCTYPE html>
<html><body>
<h2>Error Pages</h2>
<p><a href="/missing">404 page</a></p>
<p><a href="/server-error">500 page</a></p>
</body></html>"""
            self._send(200, html)
            return

        if path == "/missing":
            self._send(404, "<html><body>Not found</body></html>")
            return

        if path == "/server-error":
            self._send(500, "<html><body>Internal server error</body></html>")
            return

        # Redirects (WebProbe does not follow redirects)
        if path == "/redirects":
            html = """<!DOCTYPE html>
<html><body>
<h2>Redirects</h2>
<p><a href="/to-external">Redirect to external</a></p>
<p><a href="/to-internal">Redirect to internal</a></p>
</body></html>"""
            self._send(200, html)
            return

        if path == "/to-external":
            self.send_response(302)
            self.send_header("Location", "https://example.com/")
            self.end_headers()
            return

        if path == "/to-internal":
            self.send_response(301)
            self.send_header("Location", "/secured")
            self.end_headers()
            return

        # Catch-all 404
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/login", "/search", "/contact"):
            self._send(200, f"<html><body>{path} processed (demo)</body></html>")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
