"""Passive subdomain enumeration: certificate transparency (crt.sh) + optional Subfinder.

Results are filtered to authorized scope. No exploitation; DNS/CT lookups only.
"""
import json
import subprocess

import requests

from ..core import is_in_scope

CRTSH_URL = "https://crt.sh/"
SUBFINDER_BIN = "subfinder"


def crtsh_discovery(domain, timeout=25):
    """Query crt.sh for certificate-transparency hostnames for a domain."""
    found = set()
    try:
        r = requests.get(
            CRTSH_URL,
            params={"q": "%." + domain, "output": "json"},
            timeout=timeout,
            headers={"User-Agent": "WebProbe/1.0 (Authorized Security Assessment)"},
        )
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, list):
            return found
        for record in data:
            if not isinstance(record, dict):
                continue
            names = str(record.get("name_value", "")).splitlines()
            for name in names:
                name = name.strip().lower().rstrip(".")
                if "*" in name:
                    name = name.replace("*.", "")
                if name.endswith("." + domain) or name == domain:
                    found.add(name)
    except (requests.RequestException, ValueError):
        pass
    return found


def subfinder_discovery(domain, timeout=180):
    """Run Subfinder if installed; returns set of hosts (empty if unavailable)."""
    found = set()
    try:
        proc = subprocess.run(
            [SUBFINDER_BIN, "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=timeout,
        )
        for line in proc.stdout.splitlines():
            line = line.strip().lower().rstrip(".")
            if line:
                found.add(line)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return found


def discover(domain, scope, use_subfinder=True, verbose=False):
    """Discover subdomains for domain, filtered to scope. Returns sorted host list."""
    domain = domain.lower().rstrip(".")
    discovered = set()
    discovered |= crtsh_discovery(domain)
    if use_subfinder:
        discovered |= subfinder_discovery(domain)
    if verbose and not discovered:
        print(f"  [subdomain] no CT/subfinder results for {domain}")

    results = {h for h in discovered if is_in_scope(h, scope)}
    if is_in_scope(domain, scope):
        results.add(domain)
    return sorted(results)
