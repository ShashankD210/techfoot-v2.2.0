# TechFoot 2.2.0 — Technology Footprinting & OSINT CVE Correlation

TechFoot is a Python toolkit for identifying a target's web technology stack from public information and correlating detected products with known vulnerabilities. Core functionality uses the Python standard library; PDF export is optional.

## Legal and ethical use

Use TechFoot only against systems you own or are explicitly authorized to assess, including assets explicitly in scope under a bug-bounty program or written penetration-test agreement. The default workflow performs HTTP requests and public-record lookups. The optional `--ports` mode makes active TCP connections and must only be used with explicit authorization. You are responsible for complying with applicable laws, contracts, and program scope.

## Requirements and installation

- Python 3.8 or newer.
- Optional PDF export: WeasyPrint (install with the `pdf` extra).

```bash
python -m pip install .
# Optional PDF support
python -m pip install ".[pdf]"
```

Run from a checkout without installing:

```bash
python3 techfoot_cli.py --url https://example.com
```

## Configuration

```bash
cp .env.example .env
# Add your NVD API key to .env if you have one.
```

The NVD API key is optional. TechFoot resolves it in this order: `--nvd-api-key`, `TECHFOOT_NVD_API_KEY`, `NVD_API_KEY`, then `.env` in the current directory or package parent. Obtain a key from the [NVD API key page](https://nvd.nist.gov/developers/request-an-api-key). Never commit your real `.env` file.

## Quick start

```bash
# One target
techfoot --url https://example.com

# Multiple authorized targets (one URL per line)
techfoot --file targets.txt --workers 4

# Skip selected, slower enrichment steps
techfoot --url https://example.com --no-subdomains --no-tls-legacy-check --no-dns --no-whois

# Fingerprinting without CVE lookups
techfoot --url https://example.com --no-cve

# Opt-in active TCP connect scan (authorized targets only)
techfoot --url https://example.com --ports
```

Use `techfoot --help` for the complete CLI option list. If running from source, replace `techfoot` with `python3 techfoot_cli.py`.

## Capabilities

| Module | Capability |
|---|---|
| `fingerprint.py` | Technology detection from HTTP headers, HTML, cookies, and selected well-known paths |
| `security_headers.py` | HTTP security-header presence and configuration grading |
| `tls_analysis.py` | TLS certificate inspection and optional legacy protocol checks |
| `favicon_hash.py` | Shodan-compatible favicon MurmurHash3 fingerprint |
| `osint_recon.py` | DNS-over-HTTPS records and Certificate Transparency subdomain discovery |
| `whois_lookup.py` | Domain registration metadata lookup |
| `kev_check.py` | CISA Known Exploited Vulnerabilities enrichment |
| `port_scan.py` | Optional active TCP connect checks for common ports |
| `cve_engine.py` | NVD CPE resolution and CVE correlation |
| `report.py` | JSON, Markdown, HTML, CSV, and optional PDF reports |

## Reports and data handling

The CLI writes report files using the selected `--output` prefix (default: `techfoot_report`). Generated reports and target lists are local assessment data and are intentionally excluded from version control by `.gitignore`. Choose an output location appropriate for the sensitivity of your findings, and review reports before sharing them.

## Development

```bash
python -m compileall -q techfoot techfoot_cli.py
python -m pip install .
techfoot --help
```

Contributions should include focused tests for changed behavior. Keep active network operations opt-in, bounded by timeouts, and limited to authorized targets.
