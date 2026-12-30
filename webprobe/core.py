"""Shared HTTP session, scope enforcement and helpers."""
import time
import requests
from urllib.parse import urlparse

from .config import REQUEST_TIMEOUT, USER_AGENT, RATE_LIMIT_DELAY


def make_session():
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def load_scope(path):
    """Load authorized hosts from a scope file (one per line, # comments)."""
    hosts = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                entry = line.strip().lower()
                if entry and not entry.startswith("#"):
                    hosts.append(entry)
    except FileNotFoundError:
        return []
    return hosts


def is_in_scope(target, allowed_hosts=None):
    """Ensure target host is within authorized scope."""
    host = urlparse(target).hostname if "://" in target else target
    if allowed_hosts is None:
        return True
    host = (host or "").lower().rstrip(".")
    for entry in allowed_hosts:
        entry = entry.lower().strip()
        if entry.startswith("*."):
            base = entry[2:]
            if host == base or host.endswith("." + base):
                return True
        elif host == entry:
            return True
    return False


def safe_request(session, method, url, **kwargs):
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    kwargs.setdefault("allow_redirects", False)
    try:
        time.sleep(RATE_LIMIT_DELAY)
        return session.request(method, url, **kwargs)
    except requests.RequestException as exc:
        return None, str(exc)
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url
