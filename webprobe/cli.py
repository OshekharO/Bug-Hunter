"""WebProbe CLI entry point."""
import argparse
import os
import sys
from urllib.parse import urlparse

from . import core
from .modules import batch, sqli, xss, headers, tls, waf, paths, js_endpoint, forms, openapi, subdomain_enum, url_collector, endpoint_analyzer
from .reports import reporter
from .config import OUTPUT_DIR, SCAN_PROFILES, ALL_MODULES

MODULE_FLAGS = ["sqli", "xss", "headers", "tls", "waf", "paths", "js", "forms", "openapi", "subdomains", "urls"]


def _modules_from_profile(profile):
    return {m: (m in SCAN_PROFILES[profile]["modules"]) for m in MODULE_FLAGS}


def run():
    parser = argparse.ArgumentParser(description="WebProbe - Authorized Web Security Utility")
    parser.add_argument("-u", "--url", help="Target URL")
    parser.add_argument("--domains", help="File with one target host per line (bulk passive scan)")
    parser.add_argument("--profile", choices=list(SCAN_PROFILES.keys()), default=None,
                        help="Scan profile: quick, normal, deep")
    parser.add_argument("--threads", type=int, default=4, help="Concurrent threads for bulk scan (default 4)")
    parser.add_argument("--scope", help="Scope file (one host per line); out-of-scope targets are skipped")
    parser.add_argument("--sqli", action="store_true", help="Run SQLi checks")
    parser.add_argument("--xss", action="store_true", help="Run XSS checks")
    parser.add_argument("--headers", action="store_true", help="Run header checks")
    parser.add_argument("--tls", action="store_true", help="Run TLS checks")
    parser.add_argument("--waf", action="store_true", help="Run WAF detection")
    parser.add_argument("--paths", action="store_true", help="Run path discovery")
    parser.add_argument("--js", action="store_true", help="Run JavaScript endpoint extraction")
    parser.add_argument("--forms", action="store_true", help="Run HTML form inventory (no submit)")
    parser.add_argument("--openapi", action="store_true", help="Parse OpenAPI/Swagger spec")
    parser.add_argument("--subdomains", action="store_true", help="Enumerate subdomains (CT/Subfinder, passive)")
    parser.add_argument("--urls", action="store_true", help="Collect historical URLs (Wayback CDX, passive)")
    parser.add_argument("--all", action="store_true", help="Run all modules")
    parser.add_argument("--json", dest="json_path", help="JSON report path")
    parser.add_argument("--html", dest="html_path", help="HTML report path")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    # Resolve module selection: profile base, then --all / explicit flags
    modules = {m: False for m in MODULE_FLAGS}
    if args.profile:
        modules.update(_modules_from_profile(args.profile))
    if args.all:
        for m in ALL_MODULES:
            modules[m] = True
    for m in MODULE_FLAGS:
        if getattr(args, m):
            modules[m] = True

    if not any(modules.values()):
        print("[!] No module selected. Use --all, --profile, or specific flags.")
        sys.exit(1)

    if not args.url and not args.domains:
        print("[!] Provide -u/--url or --domains <file>.")
        sys.exit(1)

    scope = core.load_scope(args.scope) if args.scope else None

    if args.domains:
        if modules.get("subdomains") or modules.get("urls"):
            print("[!] --subdomains/--urls are single-host (root domain) operations; skipping in bulk mode.")
        targets = batch.load_targets(args.domains)
        if not targets:
            print("[!] No targets found in domains file.")
            sys.exit(1)
        print(f"\n[Bulk] {len(targets)} target(s), threads={args.threads}, profile={args.profile or 'custom'}")
        results = batch.run_batch(targets, scope, modules, threads=args.threads, verbose=args.verbose)
        summary = batch.summarize(results)
        print(f"[+] Scanned: {summary['total']} (skipped out-of-scope: {summary['skipped']})")
        print(f"[+] SQLi candidates: {summary['sqli_candidates']}")
        print(f"[+] XSS candidates: {summary['xss_candidates']}")
        print(f"[+] Missing headers: {summary['missing_headers_count']}")
        print(f"[+] TLS valid: {summary['tls_valid']}")
        print(f"[+] WAF hits: {summary['waf_detected']}")
        print(f"[+] Paths found: {summary['paths_found']}")
        print(f"[+] JS endpoints: {summary['js_endpoints']}")
        print(f"[+] Forms found: {summary['forms']}")
        print(f"[+] OpenAPI specs: {summary['openapi_found']}")

        data = {"targets": results, "summary": summary}
        if args.json_path or args.html_path:
            jp = args.json_path
            hp = args.html_path
            if jp and not os.path.dirname(jp):
                jp = os.path.join(OUTPUT_DIR, jp)
            if hp and not os.path.dirname(hp):
                hp = os.path.join(OUTPUT_DIR, hp)
            reporter.generate_report(data, json_path=jp, html_path=hp)
        else:
            reporter.generate_report(data)
        print("\n[+] Bulk assessment completed!")
        return

    # Single-target path
    url = core.normalize_url(args.url)
    session = core.make_session()

    if scope and not core.is_in_scope(url, scope):
        print("[!] Target is outside the authorized scope file.")
        sys.exit(1)

    data = {"target": url}

    # Passive enumeration/discovery (single-host, root domain oriented)
    if modules.get("subdomains") or modules.get("urls"):
        domain = (urlparse(url).hostname or "").lower().rstrip(".")
        effective_scope = scope if scope else [domain, "*." + domain]
        if modules.get("subdomains"):
            print("\n[Subdomains] Enumerating (CT/Subfinder, passive)...")
            subs = subdomain_enum.discover(domain, effective_scope, verbose=args.verbose)
            data["subdomains"] = subs
            print(f"[+] Found {len(subs)} in-scope subdomains")
        if modules.get("urls"):
            print("\n[URLs] Collecting historical URLs (Wayback CDX, passive)...")
            urls = url_collector.collect_urls(domain, effective_scope)
            data["urls"] = urls
            data["endpoints"] = endpoint_analyzer.analyze_all(urls)
            print(f"[+] Collected {len(urls)} historical URLs, {len(data['endpoints'])} analyzed")

    if modules["sqli"]:
        print("\n[SQLi] Checking...")
        res = sqli.check_sqli(session, url, verbose=args.verbose)
        data["sqli"] = res
        print(f"[+] {len(res)} SQLi candidates")

    if modules["xss"]:
        print("\n[XSS] Checking...")
        res = xss.check_xss(session, url, verbose=args.verbose)
        data["xss"] = res
        print(f"[+] {len(res)} XSS candidates")

    if modules["headers"]:
        print("\n[Headers] Checking...")
        res = headers.check_headers(session, url, verbose=args.verbose)
        data["headers"] = res
        print(f"[+] Missing: {len(res.get('missing', []))}")

    if modules["tls"]:
        print("\n[TLS] Checking...")
        res = tls.check_tls(url, verbose=args.verbose)
        data["tls"] = res
        print(f"[+] Valid: {res.get('valid')}")

    if modules["waf"]:
        print("\n[WAF] Checking...")
        res = waf.check_waf(session, url, verbose=args.verbose)
        data["waf"] = res
        print(f"[+] Detected: {res.get('detected')}")

    if modules["paths"]:
        print("\n[Paths] Checking...")
        res = paths.check_paths(session, url, verbose=args.verbose)
        data["paths"] = res
        print(f"[+] {len(res)} paths found")

    if modules["js"]:
        print("\n[JS] Extracting endpoints...")
        res = js_endpoint.check_js(session, url, verbose=args.verbose)
        data["js"] = res
        print(f"[+] Scripts scanned: {res.get('scripts_scanned')}, endpoints: {len(res.get('endpoints', []))}")

    if modules["forms"]:
        print("\n[Forms] Inventorying...")
        res = forms.check_forms(session, url, verbose=args.verbose)
        data["forms"] = res
        print(f"[+] Forms found: {len(res.get('forms', []))}")

    if modules["openapi"]:
        print("\n[OpenAPI] Parsing spec...")
        res = openapi.check_openapi(session, url, verbose=args.verbose)
        data["openapi"] = res
        if res.get("found"):
            print(f"[+] Spec: {res.get('spec')} ({len(res.get('endpoints', []))} endpoints)")
        else:
            print("[+] No OpenAPI/Swagger spec found")

    if args.json_path or args.html_path:
        jp = args.json_path
        hp = args.html_path
        if jp and not os.path.dirname(jp):
            jp = os.path.join(OUTPUT_DIR, jp)
        if hp and not os.path.dirname(hp):
            hp = os.path.join(OUTPUT_DIR, hp)
        reporter.generate_report(data, json_path=jp, html_path=hp)
    else:
        reporter.generate_report(data)

    print("\n[+] Assessment completed!")


if __name__ == "__main__":
    run()
