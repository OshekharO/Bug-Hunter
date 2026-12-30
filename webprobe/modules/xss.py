"""Reflected XSS indicator checks using harmless markers (with baseline comparison)."""
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

MARKER = "wpXSS7Probe"
# Harmless marker payloads (no script execution assumed)
XSS_PAYLOADS = [
    MARKER,
    f"<script>{MARKER}</script>",
    f"\"{MARKER}\"",
    f"'{MARKER}'",
    f"<img src=x onerror=alert('{MARKER}')>",
]


def _baseline(session, url, param, benign):
    """Fetch with a benign value for the target param to get a clean baseline."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    test_params = {k: (v[0] if isinstance(v, list) else v) for k, v in params.items()}
    test_params[param] = benign
    return urlunparse(parsed._replace(query=urlencode(test_params)))


def check_xss(session, url, verbose=False):
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return findings

    for param in params:
        # Baseline with a benign value for this param
        benign_url = _baseline(session, url, param, "benign")
        try:
            base_resp = session.get(benign_url, timeout=10, allow_redirects=False)
            base_text = base_resp.text or ""
        except Exception:
            base_text = ""

        for payload in XSS_PAYLOADS:
            test_params = {k: (v[0] if isinstance(v, list) else v) for k, v in params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))
            try:
                r = session.get(test_url, timeout=10, allow_redirects=False)
            except Exception as exc:
                if verbose:
                    print(f"  [xss] request failed: {exc}")
                continue
            body = r.text or ""

            # Only flag if the marker appears in the response AND was not present in baseline
            if MARKER in body and MARKER not in base_text:
                # Determine if reflected raw (payload appears unencoded)
                # Escape-aware: compare unescaped marker presence
                reflected_raw = payload in body
                # Heuristic: check for common HTML encoding of the payload
                encoded = re.sub(r"&#\d+;", "", body)
                findings.append({
                    "url": test_url,
                    "parameter": param,
                    "payload": payload,
                    "type": "reflected-raw" if reflected_raw else "reflected-encoded",
                    "evidence": "marker reflected; absent from baseline",
                })

    # dedupe
    seen = set()
    out = []
    for f in findings:
        key = (f["url"], f["parameter"], f["type"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
