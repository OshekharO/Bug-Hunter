"""JSON and HTML report generation."""
import json
import os
import html
from datetime import datetime
from ..config import OUTPUT_DIR


def generate_report(data, json_path=None, html_path=None):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if not json_path:
        json_path = os.path.join(OUTPUT_DIR, f"report_{timestamp}.json")
    if not html_path:
        html_path = os.path.join(OUTPUT_DIR, f"report_{timestamp}.html")

    os.makedirs(os.path.dirname(os.path.abspath(json_path)) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(html_path)) or ".", exist_ok=True)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, default=str)

    # Bulk (domain list) format: data has "targets" + "summary"
    if "targets" in data:
        rows = []
        for r in data.get("targets", []):
            if r.get("skipped"):
                rows.append(f"<tr><td>{html.escape(str(r.get('host','')))}</td><td>SKIPPED (out of scope)</td><td>-</td><td>-</td></tr>")
                continue
            sqli_n = len(r.get("sqli", []))
            xss_n = len(r.get("xss", []))
            miss = len(r.get("headers", {}).get("missing", []))
            tls_ok = "yes" if r.get("tls", {}).get("valid") else ("no" if r.get("tls") else "-")
            waf = ",".join(r.get("waf", {}).get("detected", [])) or "-"
            paths_n = len(r.get("paths", []))
            js_n = len(r.get("js", {}).get("endpoints", []))
            forms_n = len(r.get("forms", {}).get("forms", []))
            oa = "yes" if r.get("openapi", {}).get("found") else "-"
            rows.append(
                f"<tr>"
                f"<td>{html.escape(str(r.get('host','')))}</td>"
                f"<td>{sqli_n}</td><td>{xss_n}</td><td>{miss}</td>"
                f"<td>{tls_ok}</td><td>{html.escape(str(waf))}</td><td>{paths_n}</td>"
                f"<td>{js_n}</td><td>{forms_n}</td><td>{oa}</td>"
                f"</tr>"
            )
        document = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>WebProbe Bulk Report</title>
<style>
body{{font-family:Arial;margin:35px;background:#f5f6fa;}}
h1{{color:#243b55;}} table{{width:100%;border-collapse:collapse;background:#fff;margin-bottom:16px;}}
th,td{{padding:10px;border:1px solid #ddd;text-align:left;overflow-wrap:anywhere;}}
th{{background:#243b55;color:#fff;}} tr:nth-child(even){{background:#eee;}}
pre{{background:#fff;padding:12px;border:1px solid #ddd;overflow:auto;}}
</style></head><body>
<h1>WebProbe Bulk Report</h1>
<p>Generated: {datetime.now()}</p>
<p>Targets: {data.get('summary',{}).get('total','?')} | Skipped: {data.get('summary',{}).get('skipped','?')}</p>

<h2>Summary</h2>
<pre>{html.escape(json.dumps(data.get('summary',{}),indent=2))}</pre>

<h2>Per-Target Results</h2>
<table>
<tr><th>Host</th><th>SQLi cand.</th><th>XSS cand.</th><th>Missing headers</th><th>TLS valid</th><th>WAF</th><th>Paths</th><th>JS endpoints</th><th>Forms</th><th>OpenAPI</th></tr>
{''.join(rows)}
</table>

<h2>Details (first 50 targets)</h2>
<pre>{html.escape(json.dumps(data.get('targets',[])[:50],indent=2,default=str))}</pre>
</body></html>"""
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(document)
        print(f"[+] JSON report: {json_path}")
        print(f"[+] HTML report: {html_path}")
        return json_path, html_path

    # Single-target format
    sqli_rows = []
    for fnd in data.get("sqli", []):
        sqli_rows.append(
            "<tr>"
            f"<td>{html.escape(str(fnd.get('url','')))}</td>"
            f"<td>{html.escape(str(fnd.get('parameter','')))}</td>"
            f"<td>{html.escape(str(fnd.get('type','')))}</td>"
            f"<td>{html.escape(str(fnd.get('payload','')))}</td>"
            "</tr>"
        )
    xss_rows = []
    for fnd in data.get("xss", []):
        xss_rows.append(
            "<tr>"
            f"<td>{html.escape(str(fnd.get('url','')))}</td>"
            f"<td>{html.escape(str(fnd.get('parameter','')))}</td>"
            f"<td>{html.escape(str(fnd.get('type','')))}</td>"
            "</tr>"
        )
    path_rows = []
    for fnd in data.get("paths", []):
        path_rows.append(
            "<tr>"
            f"<td>{html.escape(str(fnd.get('path','')))}</td>"
            f"<td>{fnd.get('status','')}</td>"
            f"<td>{fnd.get('content_length','')}</td>"
            "</tr>"
        )
    endpoint_rows = []
    for ep in data.get("endpoints", []):
        endpoint_rows.append(
            "<tr>"
            f"<td>{html.escape(str(ep.get('url','')))}</td>"
            f"<td>{html.escape(', '.join(ep.get('sqli_candidates', [])))}</td>"
            f"<td>{html.escape(', '.join(ep.get('xss_candidates', [])))}</td>"
            f"<td>{str(ep.get('sensitive_endpoint', False))}</td>"
            f"<td>{str(ep.get('api_endpoint', False))}</td>"
            "</tr>"
        )

    document = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>WebProbe Report</title>
<style>
body{{font-family:Arial;margin:35px;background:#f5f6fa;}}
h1{{color:#243b55;}} h2{{color:#243b55;margin-top:24px;}}
table{{width:100%;border-collapse:collapse;background:#fff;margin-bottom:16px;}}
th,td{{padding:10px;border:1px solid #ddd;text-align:left;overflow-wrap:anywhere;}}
th{{background:#243b55;color:#fff;}} tr:nth-child(even){{background:#eee;}}
pre{{background:#fff;padding:12px;border:1px solid #ddd;overflow:auto;}}
</style></head><body>
<h1>WebProbe Security Report</h1>
<p>Generated: {datetime.now()}</p>
<p>Target: {html.escape(str(data.get('target','')))}</p>

<h2>Security Headers</h2>
<pre>{html.escape(json.dumps(data.get('headers',{}),indent=2))}</pre>

<h2>TLS</h2>
<pre>{html.escape(json.dumps(data.get('tls',{}),indent=2))}</pre>

<h2>WAF</h2>
<pre>{html.escape(json.dumps(data.get('waf',{}),indent=2))}</pre>

<h2>SQLi Candidates ({len(data.get('sqli',[]))})</h2>
<table><tr><th>URL</th><th>Parameter</th><th>Type</th><th>Payload</th></tr>{''.join(sqli_rows)}</table>

<h2>XSS Candidates ({len(data.get('xss',[]))})</h2>
<table><tr><th>URL</th><th>Parameter</th><th>Type</th></tr>{''.join(xss_rows)}</table>

<h2>Discovered Paths ({len(data.get('paths',[]))})</h2>
<table><tr><th>Path</th><th>Status</th><th>Length</th></tr>{''.join(path_rows)}</table>

<h2>Discovered Subdomains ({len(data.get('subdomains',[]))})</h2>
<pre>{html.escape(json.dumps(data.get('subdomains',[]),indent=2))}</pre>

<h2>Historical URLs ({len(data.get('urls',[]))}) / Endpoint Analysis</h2>
<table><tr><th>URL</th><th>SQLi cand.</th><th>XSS cand.</th><th>Sensitive</th><th>API</th></tr>{''.join(endpoint_rows)}</table>

<h2>JavaScript Endpoints ({len(data.get('js',{}).get('endpoints',[]))})</h2>
<pre>{html.escape(json.dumps(data.get('js',{}).get('endpoints',[]),indent=2,default=str))}</pre>

<h2>Forms ({len(data.get('forms',{}).get('forms',[]))})</h2>
<pre>{html.escape(json.dumps(data.get('forms',{}).get('forms',[]),indent=2,default=str))}</pre>

<h2>OpenAPI Spec</h2>
<pre>{html.escape(json.dumps(data.get('openapi',{}),indent=2,default=str))}</pre>
</body></html>"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(document)

    print(f"[+] JSON report: {json_path}")
    print(f"[+] HTML report: {html_path}")
    return json_path, html_path
