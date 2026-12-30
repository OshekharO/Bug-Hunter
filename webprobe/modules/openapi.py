"""OpenAPI/Swagger spec parsing (JSON; YAML if PyYAML is available)."""
import json

from ..config import OPENAPI_PATHS


def _load_spec(session, url, verbose=False):
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"  [openapi] {url}: {exc}")
        return None
    if r.status_code >= 400:
        return None
    text = r.text or ""
    # JSON spec
    try:
        data = json.loads(text)
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            return data
    except ValueError:
        pass
    # YAML via optional PyYAML
    try:
        import yaml  # noqa: PLC0415
        data = yaml.safe_load(text)
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            return data
    except Exception:  # noqa: BLE001
        pass
    return None


def _normalize_spec(data):
    """Return (title, version, base_url, endpoints list)."""
    info = data.get("info", {}) or {}
    title = info.get("title", "")
    version = info.get("version", "")
    servers = data.get("servers") or []
    base = servers[0].get("url", "") if servers and isinstance(servers[0], dict) else ""

    paths_data = data.get("paths") or {}
    endpoints = []
    for path, ops in paths_data.items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            params = []
            for p in (op.get("parameters") or []) + (data.get("parameters") or []):
                if not isinstance(p, dict):
                    continue
                params.append({
                    "name": p.get("name", ""),
                    "in": p.get("in", ""),
                    "required": bool(p.get("required", False)),
                    "schema": (p.get("schema") or {}).get("type", "") if isinstance(p.get("schema"), dict) else "",
                })
            endpoints.append({
                "method": method.upper(),
                "path": path,
                "summary": op.get("summary", "") or "",
                "parameters": params,
            })
    return title, version, base, endpoints


def check_openapi(session, url, verbose=False, extra_spec=None):
    """Try common spec locations (and an explicit spec URL) and parse endpoints."""
    result = {"url": url, "spec": None, "title": None, "version": None,
              "base_url": None, "endpoints": [], "found": False, "error": None}

    candidates = []
    if extra_spec:
        candidates.append(extra_spec)
    else:
        base = url if "://" in url else "https://" + url
        for p in OPENAPI_PATHS:
            candidates.append(base.rstrip("/") + p)

    for spec_url in candidates:
        data = _load_spec(session, spec_url, verbose=verbose)
        if data is None:
            continue
        title, version, base, endpoints = _normalize_spec(data)
        result.update({
            "spec": spec_url,
            "title": title,
            "version": version,
            "base_url": base,
            "endpoints": endpoints,
            "found": True,
        })
        return result

    result["error"] = "No OpenAPI/Swagger spec found"
    return result
