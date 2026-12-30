# WebProbe

Standalone modular Python command-line security utility (passive + candidate analysis only).

## Install

```
pip install -r requirements.txt
```

## Scan profiles

| Profile | Modules |
|---------|---------|
| `quick` | headers, tls, waf |
| `normal` | sqli, xss, headers, tls, waf, js, forms, openapi |
| `deep` | all modules incl. paths, subdomains, urls |

## Single-host

```
python -m webprobe -u https://example.com --all
python -m webprobe -u https://example.com --profile normal -v
python -m webprobe -u https://example.com --js --forms --openapi
python -m webprobe -u https://example.com --subdomains --urls --json results.json --html report.html
python -m webprobe -u https://example.com --all --json results.json --html report.html -v
```

## Bulk passive scanning

Scan many hosts; out-of-scope targets are skipped.

```
python -m webprobe --domains targets.txt --scope scope.txt --profile deep --threads 4
```

- `targets.txt` — one host or URL per line (`#` comments allowed)
- `scope.txt` — authorized hosts (`example.com`, `*.example.com`); required to enforce scope
- `--json results.json --html report.html` for reports; otherwise defaults to `output/`

## Modules

- **sqli** — conservative SQLi indicators (error patterns, response-length deltas vs baseline)
- **xss** — harmless marker reflection with baseline comparison
- **headers** — missing security headers
- **tls** — certificate validity/expiry
- **waf** — WAF fingerprint detection
- **paths** — common public path discovery
- **js** — JavaScript endpoint extraction (scripts + inline, endpoint-like strings)
- **forms** — HTML form inventory (parse only, never submits)
- **openapi** — OpenAPI/Swagger parsing (JSON; YAML if PyYAML installed)
- **subdomains** — passive subdomain enumeration via crt.sh certificate-transparency logs and optional Subfinder, scope-filtered
- **urls** — historical URL collection via the Wayback CDX index, scope-filtered

## Output

Reports are written to `output/` by default: JSON (full results) and HTML (summary table + details).
