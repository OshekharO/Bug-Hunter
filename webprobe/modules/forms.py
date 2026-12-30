"""HTML form inventory (parse only; never submits)."""
from html.parser import HTMLParser


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._current = None
        self._field = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._current = {
                "action": attrs.get("action", ""),
                "method": (attrs.get("method") or "get").lower(),
                "fields": [],
            }
            self.forms.append(self._current)
        elif self._current is not None and tag in ("input", "textarea", "select"):
            if tag == "input":
                self._current["fields"].append({
                    "type": attrs.get("type", "text"),
                    "name": attrs.get("name", ""),
                    "value": attrs.get("value", ""),
                })
            elif tag == "textarea":
                self._current["fields"].append({
                    "type": "textarea",
                    "name": attrs.get("name", ""),
                    "value": "",
                })
            elif tag == "select":
                self._current["fields"].append({
                    "type": "select",
                    "name": attrs.get("name", ""),
                    "value": "",
                    "options": self._collect_options(tag, attrs),
                })
            self._field = self._current["fields"][-1]

    def _collect_options(self, tag, attrs):
        return []  # simplified; option text captured in handle_data when inside select

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None
            self._field = None

    def handle_data(self, data):
        # Not needed for basic inventory; kept for option enrichment if extended.
        pass


def check_forms(session, url, verbose=False):
    """Inventory forms on a page. No submissions are made."""
    result = {"url": url, "forms": [], "error": None}
    try:
        r = session.get(url, timeout=10, allow_redirects=False)
        if r.status_code >= 400:
            result["error"] = f"HTTP {r.status_code}"
            return result
        parser = _FormParser()
        parser.feed(r.text or "")
        result["forms"] = parser.forms
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result
