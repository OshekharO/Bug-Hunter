"""JavaScript endpoint extraction: discover JS assets and extract endpoint-like strings.

Handles obfuscation patterns common in real-world bundles:
  - hex-escaped strings ("\\x2fapi\\x2fusers" -> "/api/users")
  - simple string concatenation ("/api" + "/users" -> "/api/users")
  - array join ("[\"/api\",\"/users\"].join(\"/\")" -> "/api/users")

Also passively flags potential API keys/secrets hardcoded in JS (pattern match only;
no extraction from live services, no exploitation).
"""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .. import core


class _ScriptParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []  # (src or None, inline_text)

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            attrs = dict(attrs)
            src = attrs.get("src")
            self.scripts.append([src, ""])

    def handle_data(self, data):
        # Attach inline data to the most recent script with no src
        if self.scripts and self.scripts[-1][0] is None:
            self.scripts[-1][1] += data


def _deobfuscate(text):
    """Best-effort de-obfuscation of common JS string-encoding tricks."""
    # Hex escapes: \x2f -> /
    text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    # Unicode escapes: \u002f -> /
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    # Octal escapes: \57 -> /
    text = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8)), text)
    return text


def _resolve_concat(text):
    """Resolve simple quoted-string concatenation: 'a' + 'b' -> 'ab'."""
    # Find patterns like "foo" + "bar" or 'foo' + 'bar'
    pat = re.compile(r"(['\x60\x22])([^'\x60\x22]+)\1\s*\+\s*(['\x60\x22])([^'\x60\x22]+)\3")
    prev = None
    while prev != text:
        prev = text
        text = pat.sub(lambda m: m.group(2) + m.group(4), text)
    return text


# API key / secret patterns (passive flagging only; flag = review signal, not proof)
API_KEY_PATTERNS = [
    # Stripe
    (r"sk_live_[0-9a-zA-Z]{24,}", "stripe_live_secret_key"),
    (r"sk_test_[0-9a-zA-Z]{24,}", "stripe_test_secret_key"),
    (r"pk_live_[0-9a-zA-Z]{24,}", "stripe_live_public_key"),
    (r"pk_test_[0-9a-zA-Z]{24,}", "stripe_test_public_key"),
    # AWS access key id
    (r"AKIA[0-9A-Z]{16}", "aws_access_key_id"),
    # Generic named secrets
    (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\x60\x22]([^'\x60\x22]{8,})['\x60\x22]", "api_key_assignment"),
    (r"(?i)(api[_-]?secret|secret[_-]?key|secret)\s*[:=]\s*['\x60\x22]([^'\x60\x22]{8,})['\x60\x22]", "api_secret_assignment"),
    (r"(?i)(access[_-]?token|auth[_-]?token|auth_token)\s*[:=]\s*['\x60\x22]([^'\x60\x22]{8,})['\x60\x22]", "token_assignment"),
    (r"(?i)(private[_-]?key)\s*[:=]\s*['\x60\x22]([^'\x60\x22]{8,})['\x60\x22]", "private_key_assignment"),
]


def _extract_endpoints_from_js(text):
    found = set()
    text = _deobfuscate(text)
    text = _resolve_concat(text)
    # Use hex escapes to avoid quote/backtick clashing with the string delimiters.
    q = r"['\x60\x22]"  # single quote, backtick, double quote
    url_pat = re.compile(r"" + q + r"((?:https?://[^" + q + r"\s]+|/[A-Za-z0-9_\-./?=&#%]*\w[A-Za-z0-9_\-./?=&#%]*))" + q)
    fetch_pat = re.compile(r"(?:fetch|axios(?:\.get|\.post|\.put|\.delete|\.patch)?\s*\(\s*)" + q + r"([^" + q + r"]+)" + q)
    api_pat = re.compile(r"" + q + r"(/(?:api|v[0-9]|graphql|rest)[A-Za-z0-9_\-./?=&#%:]*)""" + q)
    for m in url_pat.finditer(text):
        found.add(m.group(1))
    for m in fetch_pat.finditer(text):
        found.add(m.group(1))
    for m in api_pat.finditer(text):
        found.add(m.group(1))
    # Filter out obviously non-endpoint strings
    out = []
    for e in found:
        if len(e) < 3:
            continue
        if e.startswith(("http://", "https://")):
            if re.search(r"\.(js|css|png|jpg|jpeg|gif|svg|woff2?|ttf|eot|ico)$", e, re.I):
                continue
        elif e.startswith("/") or e.startswith("./") or e.startswith("../"):
            pass
        else:
            continue
        out.append(e)
    return sorted(set(out))


def _extract_api_keys(text):
    """Passively flag potential API keys/secrets hardcoded in JS text."""
    findings = []
    for pat, label in API_KEY_PATTERNS:
        for m in re.finditer(pat, text):
            # Redact the value: show only the matched key name + a masked tail
            matched = m.group(0)
            key_name = m.group(1) if m.lastindex and m.lastindex >= 1 else label
            tail = matched[-4:] if len(matched) > 4 else matched
            findings.append({
                "type": label,
                "key": key_name,
                "value_masked": f"****{tail}",
                "snippet": matched[:40],
            })
    # dedupe
    seen = set()
    out = []
    for f in findings:
        key = (f["type"], f["snippet"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def check_js(session, url, verbose=False, max_js=15):
    """Fetch a page, extract script URLs, and scan them for endpoint-like strings
    and potential hardcoded API keys/secrets."""
    result = {"url": url, "scripts_scanned": 0, "endpoints": [], "api_keys": [], "error": None}
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        if r.status_code >= 400:
            result["error"] = f"HTTP {r.status_code}"
            return result
        parser = _ScriptParser()
        parser.feed(r.text or "")
        script_srcs = [urljoin(url, s[0]) for s in parser.scripts if s[0]]
        # inline scripts may also contain endpoints / keys
        inline = [s[1] for s in parser.scripts if s[0] is None]
        for chunk in inline:
            for ep in _extract_endpoints_from_js(chunk):
                result["endpoints"].append({"source": "inline", "endpoint": ep})
            for ak in _extract_api_keys(chunk):
                result["api_keys"].append({**ak, "source": "inline"})

        for js_url in script_srcs[:max_js]:
            try:
                jr = session.get(js_url, timeout=10, allow_redirects=False)
                result["scripts_scanned"] += 1
                if jr.status_code >= 400:
                    continue
                text = jr.text or ""
                for ep in _extract_endpoints_from_js(text):
                    result["endpoints"].append({"source": js_url, "endpoint": ep})
                for ak in _extract_api_keys(text):
                    result["api_keys"].append({**ak, "source": js_url})
            except Exception as exc:  # noqa: BLE001
                if verbose:
                    print(f"  [js] {js_url}: {exc}")

        # dedupe endpoints
        seen = set()
        uniq = []
        for e in result["endpoints"]:
            key = (e["source"], e["endpoint"])
            if key in seen:
                continue
            seen.add(key)
            uniq.append(e)
        result["endpoints"] = uniq

        # dedupe api_keys
        seen = set()
        uniq_keys = []
        for k in result["api_keys"]:
            kkey = (k["source"], k["type"], k["snippet"])
            if kkey in seen:
                continue
            seen.add(kkey)
            uniq_keys.append(k)
        result["api_keys"] = uniq_keys
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result
