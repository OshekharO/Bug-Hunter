"""Conservative SQL injection indicator checks (no exploitation)."""
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

SQLI_ERROR_PATTERNS = [
    r"sql syntax", r"mysql_fetch", r"pg_query", r"ORA-\d+",
    r"SQLite.*Error", r"ODBC SQL Server", r"Unclosed quotation mark",
    r"quoted string not properly terminated", r"Warning: mysql",
    r"valid MySQL result", r"PostgreSQL.*ERROR", r"SQLSTATE",
]

SQLI_PAYLOADS = ["'", "\"", "1' OR '1'='1", "1\" OR \"1\"=\"1"]

TIME_PAYLOADS = ["' AND SLEEP(3)--", "'; WAITFOR DELAY '0:0:3'--"]


def _baseline(session, url):
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        return r.status_code, len(r.text), r.text
    except Exception:
        return None, 0, ""


def check_sqli(session, url, verbose=False):
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return findings

    base_status, base_len, base_text = _baseline(session, url)

    for param in params:
        for payload in SQLI_PAYLOADS:
            test_params = {k: (v[0] if isinstance(v, list) else v) for k, v in params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))
            try:
                r = session.get(test_url, timeout=10, allow_redirects=False)
            except Exception as exc:
                if verbose:
                    print(f"  [sqli] request failed: {exc}")
                continue
            # Error-based detection
            for pat in SQLI_ERROR_PATTERNS:
                if re.search(pat, r.text, re.IGNORECASE):
                    findings.append({
                        "url": test_url,
                        "parameter": param,
                        "payload": payload,
                        "type": "error-based",
                        "evidence": f"matched pattern: {pat}",
                    })
                    break
            # Boolean/length heuristic: significant body length change
            if base_len and abs(len(r.text) - base_len) > max(50, base_len * 0.25):
                findings.append({
                    "url": test_url,
                    "parameter": param,
                    "payload": payload,
                    "type": "response-diff",
                    "evidence": f"body length {len(r.text)} vs baseline {base_len}",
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
