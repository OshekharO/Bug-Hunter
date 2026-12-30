"""WAF fingerprint detection via headers/body."""
import re

WAF_SIGNATURES = {
    "Cloudflare": [r"cf-ray", r"__cfduid", r"cloudflare"],
    "AWS WAF": [r"awselb", r"x-amzn"],
    "Akamai": [r"akamai", r"ak_bmsc"],
    "Imperva": [r"incap_ses", r"visid_incap", r"imperva"],
    "Sucuri": [r"sucuri", r"x-sucuri"],
    "ModSecurity": [r"mod_security", r"NOYB"],
    "F5 BIG-IP": [r"bigip", r"f5"],
}


def check_waf(session, url, verbose=False):
    result = {"url": url, "detected": [], "headers": {}}
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        headers_text = "\n".join(f"{k}: {v}" for k, v in r.headers.items()).lower()
        body = r.text.lower()
        combined = headers_text + "\n" + body
        for name, patterns in WAF_SIGNATURES.items():
            for pat in patterns:
                if re.search(pat, combined, re.IGNORECASE):
                    if name not in result["detected"]:
                        result["detected"].append(name)
                    break
        result["status_code"] = r.status_code
    except Exception as exc:
        result["error"] = str(exc)
    return result
