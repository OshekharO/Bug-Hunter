#!/usr/bin/env python3
"""Local intentionally vulnerable-looking test site for WebProbe passive detection testing.

Serves pages that trigger WebProbe's passive detectors (forms, JS endpoints,
OpenAPI spec, SQLi/XSS candidate params, missing security headers).
Never performs actual exploitation — for passive scanner validation only.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

OPEN_API_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Test API", "version": "1.0.0"},
    "servers": [{"url": "http://127.0.0.1:9000"}],
    "paths": {
        "/api/users": {
            "get": {
                "summary": "List users",
                "parameters": [
                    {"name": "id", "in": "query", "required": True, "schema": {"type": "integer"}},
                    {"name": "search", "in": "query", "schema": {"type": "string"}},
                ],
            }
        },
        "/api/login": {
            "post": {
                "summary": "Login",
                "parameters": [
                    {"name": "user", "in": "formData", "required": True, "schema": {"type": "string"}},
                    {"name": "pass", "in": "formData", "required": True, "schema": {"type": "string"}},
                ],
            }
        },
    },
}

INDEX_HTML = """<!DOCTYPE html>
<html><head><title>Test Site</title></head>
<body>
<h1>Vulnerable Test Site (localhost)</h1>
<form action="/login" method="post">
  <input type="text" name="user" placeholder="user">
  <input type="password" name="pass" placeholder="pass">
  <button type="submit">Login</button>
</form>
<script src="/app.js"></script>
</body></html>"""

APP_JS = """
var api="/api/users";
fetch("/api/items?id=1");
const p="/admin/settings";
var q="/search?q=test";
"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # quiet

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/":
            body = INDEX_HTML
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            # deliberately omit security headers
            self.end_headers()
            self.wfile.write(body.encode())
            return

        if path == "/app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(APP_JS.encode())
            return

        if path == "/openapi.json":
            import json
            body = json.dumps(OPEN_API_SPEC).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        # SQLi candidate params (id, search)
        if path == "/search":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            q = params.get("q", [""])[0]
            body = f"<html><body>Results for: {q}</body></html>".encode()
            self.wfile.write(body)
            return

        if path == "/user":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            uid = params.get("id", [""])[0]
            body = f"<html><body>User: {uid}</body></html>".encode()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Login processed (demo)</body></html>")
            return
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
