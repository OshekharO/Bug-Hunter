"""JSON and HTML report generation (professional VAPT-style HTML)."""
import json
import os
import html
from datetime import datetime
from ..config import OUTPUT_DIR


def _count(items):
    return len(items or [])


def _sev_badge(count, color):
    return f'<span class="badge {color}">{count}</span>'


def _table(headers, rows, cls="findings"):
    th = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join(f"<tr>{''.join(f'<td>{c}</td>' for c in row)}</tr>" for row in rows)
    return f'<table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>' if rows else f'<table class="{cls}"><thead><tr>{th}</tr></thead><tbody><tr><td colspan="{len(headers)}" class="empty">None found</td></tr></tbody></table>'


def _section(title, icon, content, collapsible=True):
    cid = title.lower().replace(" ", "-")
    coll = ' class="collapsible"' if collapsible else ""
    return f'''
<div class="section">
    <div class="section-header"{coll} onclick="toggleSection('{cid}')">{icon} {title}</div>
    <div id="{cid}" class="section-content">{content}</div>
</div>'''


def _css():
    return """
<style>
* { box-sizing: border-box; }
body {
    font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    margin: 0; padding: 0;
    background: #f4f6f8; color: #1f2937;
    line-height: 1.6;
}
.report {
    max-width: 1200px; margin: 24px auto; padding: 0 20px;
}
.header {
    background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
    color: #fff; padding: 32px 28px; border-radius: 10px 10px 0 0;
    box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1);
}
.header h1 { margin: 0 0 12px 0; font-size: 26px; font-weight: 700; }
.header .meta { font-size: 13px; opacity: 0.9; margin-bottom: 4px; }
.header .disclaimer {
    margin-top: 16px; font-size: 12px; opacity: 0.85;
    border-top: 1px solid rgba(255,255,255,0.2); padding-top: 12px;
}
.summary {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 14px; padding: 24px 28px; background: #fff;
    border-bottom: 1px solid #e2e8f0;
}
.stat {
    background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
    padding: 16px; text-align: center;
}
.stat .value { font-size: 22px; font-weight: 700; color: #0f172a; }
.stat .label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 4px; }
.content { padding: 24px 28px; background: #fff; }
.section { margin: 24px 0; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }
.section-header {
    background: #f1f5f9; padding: 12px 16px; cursor: pointer;
    font-weight: 600; color: #334155; font-size: 15px;
    border-bottom: 1px solid #e2e8f0; user-select: none;
}
.section-header:hover { background: #e2e8f0; }
.section-header .badge { float: right; }
.section-content { padding: 16px; display: none; }
.section-content.open { display: block; }
table.findings { width: 100%; border-collapse: collapse; margin-top: 12px; }
table.findings th {
    background: #0f172a; color: #fff; text-align: left;
    padding: 10px 12px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.3px;
}
table.findings td { padding: 8px 12px; border-bottom: 1px solid #e2e8f0; font-size: 13px; }
table.findings tr:nth-child(even) { background: #f8fafc; }
table.findings tr:hover { background: #f1f5f9; }
table.findings td.empty { color: #94a3b8; font-style: italic; padding: 20px; text-align: center; }
.badge {
    display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px;
    font-weight: 700; color: #fff; text-transform: uppercase;
}
.badge.info { background: #3b82f6; }
.badge.low { background: #10b981; }
.badge.medium { background: #f59e0b; }
.badge.high { background: #ef4444; }
.badge.critical { background: #7f1d1d; }
.kv { display: grid; grid-template-columns: 180px 1fr; gap: 8px 16px; margin-top: 12px; }
.kv .k { color: #64748b; font-size: 13px; }
.kv .v { color: #1f2937; font-size: 13px; font-weight: 500; word-break: break-all; }
pre.code {
    background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 6px;
    overflow-x: auto; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    margin-top: 12px; border: 1px solid #1e293b;
}
ul { margin-top: 8px; padding-left: 20px; }
ul li { margin-bottom: 4px; color: #334155; }
.toc { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px 20px; margin: 20px 28px; }
.toc h3 { margin-top: 0; font-size: 14px; color: #334155; }
.toc ul { list-style: none; padding-left: 0; margin: 8px 0 0 0; }
.toc li { margin-bottom: 6px; font-size: 13px; }
.toc a { color: #2563eb; text-decoration: none; }
.toc a:hover { text-decoration: underline; }
.ok { color: #10b981; font-weight: 600; }
.warn { color: #f59e0b; font-weight: 600; }
.err { color: #ef4444; font-weight: 600; }
.api-key {
    background: #fef2f2; border: 1px solid #fecaca; border-radius: 6px;
    padding: 10px 12px; margin: 8px 0; font-size: 12px;
}
.api-key .k { color: #991b1b; font-weight: 700; }
.api-key .v { color: #7f1d1d; word-break: break-all; font-family: ui-monospace, monospace; }
.api-key .masked { color: #dc2626; }
</style>
<script>
function toggleSection(id){
    var el = document.getElementById(id);
    if(el.classList.contains('open')){ el.classList.remove('open'); }
    else { el.classList.add('open'); }
}
</script>
"""


def _headers_block(data):
    h = data.get("headers", {}) or {}
    missing = h.get("missing", [])
    present = h.get("present", [])
    rows = []
    for m in missing:
        rows.append([f'<span class="warn">MISSING</span>', html.escape(str(m.get("header",""))), html.escape(str(m.get("description","")))])
    for p in present:
        rows.append([f'<span class="ok">PRESENT</span>', html.escape(str(p)), ""])
    if not rows:
        rows.append([f'<span class="ok">N/A</span>', "-", "No header data"])
    return _table(["Status", "Header", "Description"], rows)

def _tls_block(data):
    t = data.get("tls", {}) or {}
    if t.get("error"):
        content = f'<div class="kv"><div class="k">Status</div><div class="v err">Error</div>'
        content += f'<div class="k">Message</div><div class="v">{html.escape(str(t.get("error","")))}</div></div>'
    else:
        valid = t.get("valid", False)
        status = '<span class="ok">VALID</span>' if valid else '<span class="err">INVALID / NONE</span>'
        content = f'<div class="kv">'
        content += f'<div class="k">Valid</div><div class="v">{status}</div>'
        content += f'<div class="k">Protocol</div><div class="v">{html.escape(str(t.get("protocol","-")))}</div>'
        content += f'<div class="k">Days Remaining</div><div class="v">{html.escape(str(t.get("days_remaining","-")))}</div>'
        content += f'<div class="k">Issuer CN</div><div class="v">{html.escape(str(t.get("issuer",{}).get("commonName","-")))}</div>'
        content += f'<div class="k">Subject CN</div><div class="v">{html.escape(str(t.get("subject",{}).get("commonName","-")))}</div>'
        content += f'<div class="k">Not Before</div><div class="v">{html.escape(str(t.get("not_before","-")))}</div>'
        content += f'<div class="k">Not After</div><div class="v">{html.escape(str(t.get("not_after","-")))}</div>'
        content += '</div>'
    return content

def _waf_block(data):
    w = data.get("waf", {}) or {}
    detected = w.get("detected", [])
    if detected:
        rows = [[d] for d in detected]
        content = _table(["WAF Fingerprint"], rows)
    else:
        content = '<p class="empty">No WAF fingerprints detected.</p>'
    return content

def _sqli_block(data):
    rows = []
    for f in data.get("sqli", []) or []:
        rows.append([
            html.escape(str(f.get("url",""))),
            html.escape(str(f.get("parameter",""))),
            f'<span class="badge medium">{html.escape(str(f.get("type","")))}</span>',
            html.escape(str(f.get("payload",""))),
            html.escape(str(f.get("evidence",""))),
        ])
    content = _table(["URL", "Parameter", "Type", "Payload", "Evidence"], rows)
    return f'<p class="ok">{_count(data.get("sqli"))} candidate(s) identified for manual verification.</p>' + content

def _xss_block(data):
    rows = []
    for f in data.get("xss", []) or []:
        rows.append([
            html.escape(str(f.get("url",""))),
            html.escape(str(f.get("parameter",""))),
            f'<span class="badge medium">{html.escape(str(f.get("type","")))}</span>',
            html.escape(str(f.get("payload",""))),
            html.escape(str(f.get("evidence",""))),
        ])
    content = _table(["URL", "Parameter", "Type", "Payload", "Evidence"], rows)
    return f'<p class="ok">{_count(data.get("xss"))} candidate(s) identified for manual verification.</p>' + content

def _paths_block(data):
    rows = []
    for p in data.get("paths", []) or []:
        status = p.get("status", "-")
        status_cls = "ok" if status in (200,) else ("warn" if status in (301,302,403,401) else "err")
        rows.append([
            html.escape(str(p.get("path",""))),
            f'<span class="badge {status_cls}">{status}</span>',
            html.escape(str(p.get("content_length",""))),
        ])
    content = _table(["Path", "Status", "Content-Length"], rows)
    return f'<p>{_count(data.get("paths"))} path(s) responded.</p>' + content

def _js_block(data):
    j = data.get("js", {}) or {}
    endpoints = j.get("endpoints", []) or []
    keys = j.get("api_keys", []) or []
    ep_rows = [[html.escape(e.get("endpoint","")), html.escape(str(e.get("source","")))] for e in endpoints]
    key_rows = []
    for k in keys:
        key_rows.append([
            f'<span class="badge high">{html.escape(str(k.get("type","")))}</span>',
            html.escape(str(k.get("key",""))),
            f'<span class="masked">{html.escape(str(k.get("value_masked","")))}</span>',
            html.escape(str(k.get("snippet",""))[:60]),
            html.escape(str(k.get("source",""))),
        ])
    content = ''
    if ep_rows:
        content += f'<p>{len(ep_rows)} endpoint(s) extracted.</p>' + _table(["Endpoint", "Source"], ep_rows)
    if key_rows:
        content += '<h4 style="margin-top:20px;color:#991b1b;">Potential API Keys / Secrets (masked)</h4>'
        content += _table(["Type", "Key Name", "Value", "Snippet", "Source"], key_rows)
    if not ep_rows and not key_rows:
        content = '<p class="empty">No JS endpoints or API keys found.</p>'
    return content

def _forms_block(data):
    f = data.get("forms", {}) or {}
    forms = f.get("forms", []) or []
    rows = []
    for form in forms:
        fields = ", ".join(fld.get("name","") for fld in (form.get("fields") or []))
        rows.append([
            html.escape(str(form.get("method","")).upper()),
            html.escape(str(form.get("action",""))),
            html.escape(fields),
        ])
    content = _table(["Method", "Action", "Fields"], rows)
    return f'<p class="ok">{len(forms)} form(s) inventoried (no submission performed).</p>' + content

def _openapi_block(data):
    o = data.get("openapi", {}) or {}
    if not o.get("found"):
        return _section("OpenAPI / Swagger Spec", "\u2699", '<p class="empty">No OpenAPI/Swagger spec discovered.</p>')
    eps = o.get("endpoints", []) or []
    rows = [[ep.get("method",""), html.escape(str(ep.get("path",""))), html.escape(str(ep.get("summary","")))] for ep in eps]
    params = []
    for ep in eps:
        for p in (ep.get("parameters") or []):
            params.append([
                html.escape(str(ep.get("method",""))),
                html.escape(str(ep.get("path",""))),
                html.escape(str(p.get("name",""))),
                html.escape(str(p.get("in",""))),
                "yes" if p.get("required") else "no",
                html.escape(str(p.get("schema",""))),
            ])
    content = f'''
    <div class="kv">
        <div class="k">Title</div><div class="v">{html.escape(str(o.get("title","")))}</div>
        <div class="k">Version</div><div class="v">{html.escape(str(o.get("version","")))}</div>
        <div class="k">Base URL</div><div class="v">{html.escape(str(o.get("base_url","")))}</div>
        <div class="k">Spec URL</div><div class="v">{html.escape(str(o.get("spec","")))}</div>
    </div>
    <h4 style="margin-top:20px;">Endpoints ({len(eps)})</h4>
    ''' + _table(["Method", "Path", "Summary"], rows)
    if params:
        content += f'<h4 style="margin-top:20px;">Parameters ({len(params)})</h4>' + _table(["Method", "Path", "Name", "In", "Required", "Schema"], params)
    return content

def _subdomains_block(data):
    subs = data.get("subdomains", []) or []
    rows = [[s] for s in subs]
    content = _table(["Subdomain"], rows)
    return f'<p>{len(subs)} in-scope subdomain(s) discovered.</p>' + content

def _urls_block(data):
    urls = data.get("urls", []) or []
    endpoints = data.get("endpoints", []) or []
    rows = []
    for ep in endpoints:
        matched = ep.get("sensitive_matched") or []
        sens_html = (
            '<span class="warn">Yes</span> <span class="badge info">'
            + html.escape(", ".join(matched)) + '</span>'
        ) if matched else '<span class="ok">No</span>'
        rows.append([
            html.escape(str(ep.get("url",""))),
            html.escape(", ".join(ep.get("sqli_candidates", [])) or "-"),
            html.escape(", ".join(ep.get("xss_candidates", [])) or "-"),
            sens_html,
            "Yes" if ep.get("api_endpoint") else "No",
        ])
    content = _table(["URL", "SQLi Cand.", "XSS Cand.", "Sensitive (matched)", "API"], rows)
    return f'<p>{len(urls)} URL(s) collected; {len(endpoints)} analyzed.</p>' + content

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

    # ---- Build counts ----
    sqli_n = _count(data.get("sqli"))
    xss_n = _count(data.get("xss"))
    headers = data.get("headers", {}) or {}
    missing_n = _count(headers.get("missing"))
    tls_valid = bool((data.get("tls") or {}).get("valid"))
    waf_n = _count((data.get("waf") or {}).get("detected"))
    paths_n = _count(data.get("paths"))
    js_n = _count((data.get("js") or {}).get("endpoints"))
    keys_n = _count((data.get("js") or {}).get("api_keys"))
    forms_n = _count((data.get("forms") or {}).get("forms"))
    oa_found = bool((data.get("openapi") or {}).get("found"))
    subs_n = _count(data.get("subdomains"))
    urls_n = _count(data.get("urls"))

    total_findings = sqli_n + xss_n + missing_n + waf_n + paths_n + js_n + keys_n + forms_n

    # ---- Bulk format ----
    if "targets" in data:
        rows = []
        for r in data.get("targets", []):
            if r.get("skipped"):
                rows.append(f"<tr><td>{html.escape(str(r.get('host','')))}</td><td colspan='9' class='empty'>SKIPPED — out of authorized scope</td></tr>")
                continue
            rows.append([
                html.escape(str(r.get('host',''))),
                str(_count(r.get("sqli"))),
                str(_count(r.get("xss"))),
                str(_count((r.get("headers") or {}).get("missing"))),
                "Yes" if (r.get("tls") or {}).get("valid") else "No",
                ", ".join((r.get("waf") or {}).get("detected", [])) or "-",
                str(_count(r.get("paths"))),
                str(_count((r.get("js") or {}).get("endpoints"))),
                str(_count((r.get("js") or {}).get("api_keys"))),
            ])
        bulk_table = _table(
            ["Host", "SQLi", "XSS", "Missing Headers", "TLS Valid", "WAF", "Paths", "JS Endpoints", "API Keys"],
            rows
        )
        summary_html = f'''
        <div class="summary">
            <div class="stat"><div class="value">{data.get('summary',{}).get('total','?')}</div><div class="label">Targets</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('skipped','?')}</div><div class="label">Skipped (out of scope)</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('sqli_candidates','?')}</div><div class="label">SQLi Candidates</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('xss_candidates','?')}</div><div class="label">XSS Candidates</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('missing_headers_count','?')}</div><div class="label">Missing Headers</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('js_endpoints','?')}</div><div class="label">JS Endpoints</div></div>
            <div class="stat"><div class="value">{data.get('summary',{}).get('forms','?')}</div><div class="label">Forms</div></div>
        </div>'''
        document = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>WebProbe Bulk Report</title>{_css()}</head><body>
        <div class="report">
            <div class="header">
                <h1>\U0001F6E1 WebProbe Bulk Security Report</h1>
                <div class="meta">Generated: {datetime.now()}</div>
                <div class="meta">Targets: {data.get('summary',{}).get('total','?')} &bull; Skipped: {data.get('summary',{}).get('skipped','?')}</div>
                <div class="disclaimer">PASSIVE ASSESSMENT ONLY — Candidate indicators for authorized manual verification. No exploitation performed.</div>
            </div>
            {summary_html}
            <div class="content">
                <h2>Per-Target Results</h2>
                {bulk_table}
                <h2>Target Details (first 50)</h2>
                <div class="section"><div class="section-header">Raw JSON</div>
                <div class="section-content"><pre class="code">{html.escape(json.dumps(data.get('targets',[])[:50], indent=2, default=str))}</pre></div></div>
            </div>
        </div></body></html>"""
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(document)
        print(f"[+] JSON report: {json_path}")
        print(f"[+] HTML report: {html_path}")
        return json_path, html_path

    # ---- Single-target format ----
    target = html.escape(str(data.get("target","")))
    toc_items = [
        ("Executive Summary", "summary"),
        ("HTTP Security Headers", "headers"),
        ("TLS / Certificate", "tls"),
        ("WAF Detection", "waf"),
        ("SQL Injection Candidates", "sqli"),
        ("Reflected XSS Candidates", "xss"),
        ("Common Path Discovery", "paths"),
        ("JavaScript Endpoints & API Keys", "js"),
        ("HTML Form Inventory", "forms"),
        ("OpenAPI / Swagger Spec", "openapi"),
        ("Subdomain Enumeration", "subdomains"),
        ("Historical URLs & Endpoint Analysis", "urls"),
    ]
    toc = '<div class="toc"><h3>Contents</h3><ul>' + "".join(
        f'<li><a href="#{k}">{name}</a></li>' for name, k in toc_items
    ) + '</ul></div>'

    sections = []
    sections.append(_section("Executive Summary", "\U0001F4CA", f'''
        <div class="summary">
            <div class="stat"><div class="value">{total_findings}</div><div class="label">Total Findings</div></div>
            <div class="stat"><div class="value">{sqli_n}</div><div class="label">SQLi Candidates</div></div>
            <div class="stat"><div class="value">{xss_n}</div><div class="label">XSS Candidates</div></div>
            <div class="stat"><div class="value">{missing_n}</div><div class="label">Missing Headers</div></div>
            <div class="stat"><div class="value">{waf_n}</div><div class="label">WAF Detected</div></div>
            <div class="stat"><div class="value">{paths_n}</div><div class="label">Paths Found</div></div>
            <div class="stat"><div class="value">{js_n}</div><div class="label">JS Endpoints</div></div>
            <div class="stat"><div class="value">{keys_n}</div><div class="label">API Keys</div></div>
            <div class="stat"><div class="value">{forms_n}</div><div class="label">Forms</div></div>
            <div class="stat"><div class="value">{subs_n}</div><div class="label">Subdomains</div></div>
            <div class="stat"><div class="value">{urls_n}</div><div class="label">URLs</div></div>
        </div>
        <p><strong>Target:</strong> {target}</p>
        <p><strong>Method:</strong> Passive reconnaissance + candidate analysis only. No payloads injected, no data extracted.</p>
    ''', collapsible=False))

    sections.append(_section("HTTP Security Headers", "\U0001F510", _headers_block(data), collapsible=True))
    sections.append(_section("TLS / Certificate", "\U0001F512", _tls_block(data), collapsible=True))
    sections.append(_section("WAF Detection", "\u26A1", _waf_block(data), collapsible=True))
    sections.append(_section("SQL Injection Candidates", "\U0001F527", _sqli_block(data), collapsible=True))
    sections.append(_section("Reflected XSS Candidates", "\U0001F50E", _xss_block(data), collapsible=True))
    sections.append(_section("Common Path Discovery", "\U0001F50D", _paths_block(data), collapsible=True))
    sections.append(_section("JavaScript Endpoints & API Keys", "\U0001F4BB", _js_block(data), collapsible=True))
    sections.append(_section("HTML Form Inventory", "\U0001F4CB", _forms_block(data), collapsible=True))
    sections.append(_section("OpenAPI / Swagger Spec", "\u2699", _openapi_block(data), collapsible=True))
    sections.append(_section("Subdomain Enumeration", "\U0001F310", _subdomains_block(data), collapsible=True))
    sections.append(_section("Historical URLs & Endpoint Analysis", "\U0001F4EE", _urls_block(data), collapsible=True))

    document = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>WebProbe Security Report</title>{_css()}</head><body>
    <div class="report">
        <div class="header">
            <h1>\U0001F6E1 WebProbe Security Report</h1>
            <div class="meta">Generated: {datetime.now()}</div>
            <div class="meta">Target: {target}</div>
            <div class="disclaimer">PASSIVE ASSESSMENT ONLY — Candidate indicators for authorized manual verification. No exploitation performed. A candidate does not confirm a vulnerability.</div>
        </div>
        {toc}
        <div class="content">
            {''.join(sections)}
        </div>
    </div></body></html>"""
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(document)

    print(f"[+] JSON report: {json_path}")
    print(f"[+] HTML report: {html_path}")
    return json_path, html_path
