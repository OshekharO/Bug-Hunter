"""Bulk passive scanning over a domain list."""
import json
from urllib.parse import urlparse

from .. import core
from ..modules import sqli, xss, headers, tls, waf, paths, js_endpoint, forms, openapi


def load_targets(path):
    targets = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(line)
    return targets


def load_scope(path):
    return core.load_scope(path) if hasattr(core, "load_scope") else []


def target_hostname(target):
    """Extract hostname from a URL or bare host[:port] target."""
    target = target.strip()
    if "://" in target:
        return (urlparse(target).hostname or "").lower().rstrip(".")
    # bare host:port (IPv6 in brackets supported)
    if target.startswith("["):
        end = target.find("]")
        return target[1:end].lower()
    if target.count(":") == 1 and target.split(":")[1].isdigit():
        return target.split(":")[0].lower()
    return target.lower().rstrip(".")


def scan_host(session, host, scope, modules, verbose=False):
    """Run the selected passive modules against one host."""
    host = host.strip().lower()
    name = target_hostname(host)
    if scope and not core.is_in_scope(name, scope):
        return {"host": host, "skipped": True, "reason": "out of scope"}

    result = {"host": host, "skipped": False}
    url = core.normalize_url(host)

    if modules.get("sqli"):
        try:
            result["sqli"] = sqli.check_sqli(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["sqli_error"] = str(exc)
    if modules.get("xss"):
        try:
            result["xss"] = xss.check_xss(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["xss_error"] = str(exc)
    if modules.get("headers"):
        try:
            result["headers"] = headers.check_headers(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["headers_error"] = str(exc)
    if modules.get("tls"):
        try:
            result["tls"] = tls.check_tls(url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["tls_error"] = str(exc)
    if modules.get("waf"):
        try:
            result["waf"] = waf.check_waf(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["waf_error"] = str(exc)
    if modules.get("paths"):
        try:
            result["paths"] = paths.check_paths(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["paths_error"] = str(exc)
    if modules.get("js"):
        try:
            result["js"] = js_endpoint.check_js(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["js_error"] = str(exc)
    if modules.get("forms"):
        try:
            result["forms"] = forms.check_forms(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["forms_error"] = str(exc)
    if modules.get("openapi"):
        try:
            result["openapi"] = openapi.check_openapi(session, url, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            result["openapi_error"] = str(exc)

    return result


def run_batch(targets, scope, modules, threads=4, verbose=False):
    session = core.make_session()
    results = []

    def worker(target):
        return scan_host(session, target, scope, modules, verbose=verbose)

    if threads and threads > 1:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(worker, t): t for t in targets}
            for fut in as_completed(futures):
                results.append(fut.result())
    else:
        for t in targets:
            results.append(worker(t))

    results.sort(key=lambda r: r.get("host", ""))
    return results


def summarize(results):
    summary = {
        "total": len(results),
        "skipped": sum(1 for r in results if r.get("skipped")),
        "sqli_candidates": 0,
        "xss_candidates": 0,
        "missing_headers_count": 0,
        "tls_valid": 0,
        "waf_detected": [],
        "paths_found": 0,
        "js_endpoints": 0,
        "forms": 0,
        "openapi_found": 0,
    }
    for r in results:
        if r.get("skipped"):
            continue
        summary["sqli_candidates"] += len(r.get("sqli", []))
        summary["xss_candidates"] += len(r.get("xss", []))
        summary["missing_headers_count"] += len(r.get("headers", {}).get("missing", []))
        if r.get("tls", {}).get("valid"):
            summary["tls_valid"] += 1
        if r.get("waf", {}).get("detected"):
            summary["waf_detected"].extend(r["waf"]["detected"])
        summary["paths_found"] += len(r.get("paths", []))
        summary["js_endpoints"] += len(r.get("js", {}).get("endpoints", []))
        summary["forms"] += len(r.get("forms", {}).get("forms", []))
        if r.get("openapi", {}).get("found"):
            summary["openapi_found"] += 1
    summary["waf_detected"] = sorted(set(summary["waf_detected"]))
    return summary
