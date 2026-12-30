# TechFoot 2.2.0 — Technology Footprinting & OSINT CVE Correlation

TechFoot is a Python toolkit for identifying a target's web technology stack from public information and correlating detected products with known vulnerabilities. Core functionality uses the Python standard library; PDF export is optional.

## Legal and ethical use

Use TechFoot only against systems you own or are explicitly authorized to assess, including assets explicitly in scope under a bug-bounty program or written penetration-test agreement. The optional `--ports` mode makes active TCP connections and must only be used with explicit authorization. You are responsible for complying with applicable laws, contracts, and program scope.

## Requirements and installation

- Python 3.8 or newer.
- Optional PDF export: WeasyPrint (install with the `pdf` extra).

```bash
python -m pip install .
python -m pip install ".[pdf]"  # optional PDF support
```

For development and tests:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

## Configuration

```bash
cp .env.example .env
# Add your NVD API key to .env if you have one.
```

The NVD API key is optional. TechFoot resolves it in this order: `--nvd-api-key`, `TECHFOOT_NVD_API_KEY`, `NVD_API_KEY`, then `.env` in the current directory or package parent. Obtain a key from the [NVD API key page](https://nvd.nist.gov/developers/request-an-api-key). Never commit your real `.env` file.

## Quick start

```bash
# One public target
techfoot --url https://example.com

# Multiple authorized targets (one URL per line)
techfoot --file targets.txt --workers 4

# Authorized internal target: explicitly opt in to private address ranges
techfoot --url https://10.0.0.5 --allow-private-targets

# Skip slower enrichment steps
techfoot --url https://example.com --no-subdomains --no-tls-legacy-check --no-dns --no-whois

# Fingerprinting without CVE lookups
techfoot --url https://example.com --no-cve

# Opt-in active TCP connect scan (authorized targets only)
techfoot --url https://example.com --ports
```

Use `techfoot --help` for the complete CLI option list. If running from source, replace `techfoot` with `python3 techfoot_cli.py`.

## Safety controls

- Only HTTP and HTTPS schemes are accepted; URLs containing credentials are rejected.
- Resolved IP addresses are checked. Private, loopback, link-local, multicast, unspecified, and reserved destinations are blocked by default. Use `--allow-private-targets` only for systems you own or are explicitly authorized to assess on internal networks.
- Redirect destinations are revalidated before fingerprint and favicon HTTP clients follow them, preventing those clients from silently redirecting to an internal address.
- HTTP requests and response reads have timeouts/size limits. Active port scanning remains opt-in.
- DNS checks occur before requests, but application-level validation cannot fully eliminate DNS-rebinding or time-of-check/time-of-use races. For high-assurance use, run scans behind a controlled outbound proxy or firewall that validates destination IPs at connection time; see [Network-level egress controls](#network-level-egress-controls).

## CVE interpretation

TechFoot distinguishes NVD CPE-correlated results from broad keyword-only candidates. CPE correlation is stronger evidence but is not proof that a specific deployment is vulnerable; validate affected versions, configuration, platform and patch state. Keyword-only matches are unverified candidates and are weighted conservatively in the numeric triage score. CISA KEV membership means a CVE is known to be exploited in the wild, not that the scanned asset is necessarily affected.

## Capabilities

| Module | Capability |
|---|---|
| `fingerprint.py` | Technology detection from HTTP headers, HTML, cookies, and selected well-known paths |
| `target_validation.py` | URL/IP validation and redirect destination checks |
| `security_headers.py` | HTTP security-header presence and configuration grading |
| `tls_analysis.py` | TLS certificate inspection and optional legacy protocol checks |
| `favicon_hash.py` | Shodan-compatible favicon MurmurHash3 fingerprint |
| `osint_recon.py` | DNS-over-HTTPS records and Certificate Transparency subdomain discovery |
| `whois_lookup.py` | Domain registration metadata lookup |
| `kev_check.py` | CISA Known Exploited Vulnerabilities enrichment |
| `port_scan.py` | Optional active TCP connect checks for common ports |
| `cve_engine.py` | NVD CPE resolution and CVE correlation |
| `report.py` | JSON, Markdown, HTML, CSV, and optional PDF reports |

## Network-level egress controls

Application URL/DNS validation is defense in depth, not a complete DNS-rebinding
or time-of-check/time-of-use defense. For high-assurance deployments:

1. Run TechFoot in a dedicated VM, container, or network namespace.
2. Deny direct outbound traffic from the scanner at the host/network firewall.
3. Allow the scanner to reach only a managed egress proxy.
4. Configure `HTTPS_PROXY` and `HTTP_PROXY` to use that proxy. Configure
   `NO_PROXY` narrowly (ideally empty for scans).
5. Make the proxy resolve each destination itself and reject loopback, link-local,
   RFC1918, IPv6 ULA, IPv4/IPv6-mapped private, multicast, reserved, and cloud
   metadata ranges at connection time. Re-check every new connection and redirect.
6. Permit only the authorized target hostnames/IPs and the enrichment services
   required by the scan (NVD, CISA KEV, and Certificate Transparency). Log and
   alert on denied destinations.

A proxy that only checks hostname strings is insufficient: enforce the policy
against the actual resolved destination address when the TCP connection is made.
For internal assessments, create a separate policy with explicit internal target
allowlists rather than disabling the default protections globally. TechFoot does
not install firewall rules or operate the proxy; these controls must be provided
by the deployment environment.

## Release artifact verification

After downloading a release, verify both its file hashes and GitHub build provenance before installation. The repository's **Verify published release** workflow can do both: open Actions, select that workflow, choose **Run workflow**, and enter the release tag (for example, `v2.2.0`). It downloads the release assets, checks `SHA256SUMS`, and runs `gh attestation verify` against each distributable artifact.

For manual verification with GitHub CLI:

```bash
gh release download v2.2.0 --repo ShashankD210/techfoot-v2.2.0 --dir release
(cd release && sha256sum --check SHA256SUMS)
gh attestation verify release/techfoot-2.2.0-py3-none-any.whl --repo ShashankD210/techfoot-v2.2.0
```

Use the actual wheel filename from the downloaded release. A valid checksum detects accidental or malicious file changes relative to the published manifest; provenance verification additionally checks the artifact's GitHub attestation and repository identity.

## Reports and data handling

The CLI writes report files using the selected `--output` prefix (default: `techfoot_report`). Each report is written to a temporary file in the destination directory and atomically replaces its final path only after the write completes, preventing interrupted writes from leaving truncated individual reports. Generated reports and target lists are local assessment data and are intentionally excluded from version control by `.gitignore`. Choose an output location appropriate for the sensitivity of your findings, and review reports before sharing them.

## Automated security maintenance

The regular CI workflow audits dependencies on every pull request and push to `main`. A separate scheduled dependency audit also runs every Monday and can be started manually from the Actions tab. A detected vulnerability fails the scheduled workflow and is surfaced in GitHub Actions so maintainers can investigate and update the affected dependency.

The CLI regression suite exercises successful scans, scan failures, and report-write failures using mocked network-facing scanner components; it does not send requests to external targets.

## Quality and maintenance

GitHub Actions runs tests, source compilation and package builds on Python 3.8, 3.10 and 3.12 for pushes and pull requests. Dependabot checks Python dependencies and GitHub Actions weekly, and CI runs a pip-audit vulnerability check against the installed dependency set. Actions are pinned to verified commit SHAs. Tag-based releases publish source/wheel artifacts, a `SHA256SUMS` manifest, and GitHub build-provenance attestations; verify checksums and attestations before trusting downloaded artifacts. NVD requests retry transient rate-limit/server/network failures with bounded backoff, and structured logs redact URL query strings. The CLI supports `--log-format json` and `--log-file PATH`, and returns a non-zero exit status if any target scan fails. Review update pull requests and security advisories before merging.

## Development

```bash
python -m compileall -q techfoot techfoot_cli.py
python -m pip install -e ".[dev]"
python -m pytest -q
techfoot --help
```

Contributions should include focused tests for changed behavior. Keep active network operations opt-in, bounded by timeouts, and limited to authorized targets.
