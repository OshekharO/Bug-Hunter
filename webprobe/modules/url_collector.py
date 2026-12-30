"""Passive historical URL collection via the Wayback CDX index + static endpoint analysis.

No exploitation; queries the public CDX index and filters results to authorized scope.
"""
import requests
from urllib.parse import urlparse, parse_qs

from ..core import is_in_scope
from .endpoint_analyzer import analyze_all

CDX_URL = "https://web.archive.org/cdx/search/cdx"


def collect_urls(domain, scope, limit=5000, timeout=30):
    """Return archived 200 URLs for *.domain/* that are within scope."""
    collected = set()
    try:
        r = requests.get(
            CDX_URL,
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "filter": "statuscode:200",
                "limit": limit,
            },
            timeout=timeout,
            headers={"User-Agent": "WebProbe/1.0 (Authorized Security Assessment)"},
        )
        r.raise_for_status()
        records = r.json()
        if not isinstance(records, list) or len(records) < 2:
            return []
        for record in records[1:]:
            if not record:
                continue
            url = record[0]
            try:
                host = urlparse(url).hostname
            except ValueError:
                continue
            if host and is_in_scope(host, scope):
                collected.add(url)
    except (requests.RequestException, ValueError):
        pass
    return sorted(collected)
