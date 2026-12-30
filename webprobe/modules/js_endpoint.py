"""JavaScript endpoint extraction: discover JS assets and extract endpoint-like strings."""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .. import core

# Patterns for endpoints inside JS bundles (built with hex quote escapes in the extractor)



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


def _extract_endpoints_from_js(text):
    found = set()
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


def check_js(session, url, verbose=False, max_js=15):
    """Fetch a page, extract script URLs, and scan them for endpoint-like strings."""
    result = {"url": url, "scripts_scanned": 0, "endpoints": [], "error": None}
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        if r.status_code >= 400:
            result["error"] = f"HTTP {r.status_code}"
            return result
        parser = _ScriptParser()
        parser.feed(r.text or "")
        script_srcs = [urljoin(url, s[0]) for s in parser.scripts if s[0]]
        # inline scripts may also contain endpoints
        inline = [s[1] for s in parser.scripts if s[0] is None]
        for chunk in inline:
            for ep in _extract_endpoints_from_js(chunk):
                result["endpoints"].append({"source": "inline", "endpoint": ep})

        for js_url in script_srcs[:max_js]:
            try:
                jr = session.get(js_url, timeout=10, allow_redirects=False)
                result["scripts_scanned"] += 1
                if jr.status_code >= 400:
                    continue
                for ep in _extract_endpoints_from_js(jr.text or ""):
                    result["endpoints"].append({"source": js_url, "endpoint": ep})
            except Exception as exc:  # noqa: BLE001
                if verbose:
                    print(f"  [js] {js_url}: {exc}")

        # dedupe
        seen = set()
        uniq = []
        for e in result["endpoints"]:
            key = (e["source"], e["endpoint"])
            if key in seen:
                continue
            seen.add(key)
            uniq.append(e)
        result["endpoints"] = uniq
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result
