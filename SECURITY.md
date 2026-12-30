# Security Policy

## Supported versions

| Version | Support status |
|---|---|
| 2.2.x | Supported |

Security fixes are provided for the latest maintained 2.2.x release. Older versions should be upgraded before reporting an issue against them.

## Reporting a vulnerability

Please do not disclose exploitable vulnerabilities in a public issue.

Use GitHub's **Report a vulnerability** / private vulnerability reporting feature for this repository when it is enabled. If private reporting is unavailable, contact the repository maintainers privately through their GitHub profile and include:

- A concise description and potential impact.
- Affected version, commit, and relevant configuration.
- Reproduction steps or a proof of concept that does not access third-party data.
- Any suggested mitigation.

Please allow maintainers a reasonable opportunity to investigate and coordinate a fix before public disclosure. Do not include real API keys, credentials, customer data, or sensitive scan results in a report.

## Incident response

For a suspected compromise, exposed credential, malicious release, or exploitable defect:

1. **Triage privately.** Record the report, affected versions/commits, severity, reproduction evidence, and known exposure. Avoid public issues containing exploit details or sensitive scan data.
2. **Contain.** Revoke and rotate exposed credentials immediately. If a release or workflow is suspect, pause distribution, restrict affected tokens, and disable compromised automation while preserving audit logs.
3. **Assess scope.** Identify affected tags, artifacts, workflow runs, dependencies, users, and data. Verify release checksums and provenance; do not treat a valid checksum alone as proof of a trusted build.
4. **Remediate and validate.** Patch the root cause, add a regression test, run the full CI matrix and dependency audit, and build a fresh release from a reviewed commit.
5. **Coordinate disclosure.** Notify affected users through an appropriate private channel, publish an advisory when a fix is available, and include affected versions, impact, mitigation, and upgrade guidance without exposing secrets or customer data.
6. **Close out.** Preserve relevant logs, document the timeline and corrective actions, and review repository permissions, workflow tokens, and branch protection.

Do not commit incident artifacts, credentials, target lists, or raw sensitive scan reports to the repository.

## Repository security settings

The workflows in this repository provide automated checks, but several protections must be enabled and periodically verified in GitHub repository settings:

- **Code scanning:** The repository's security documentation records CodeQL default-setup analyses for Python and GitHub Actions. Keep that default setup enabled and review findings in the repository's Security tab. Do not add a second advanced CodeQL workflow for the same languages unless you deliberately switch configurations; default and advanced setup should not be maintained simultaneously.
- **Secret scanning and push protection:** Enable both under **Settings → Advanced Security** where available. Keep push protection enabled so detected credentials are blocked before they enter repository history. If a secret is exposed, revoke it at the issuing service first; deleting the commit does not invalidate the credential.
- **Private vulnerability reporting:** Enable it under **Settings → Security → Advisories** so reporters can disclose vulnerabilities privately.
- **Branch protection:** The repository currently has an active ruleset named **DGTS**. Its observed rules prohibit branch deletion and non-fast-forward updates, but do not require pull requests, approvals, or successful status checks. Treat this as a baseline, not complete protection for `main`. Add a rule targeting `main` that requires pull requests, at least one independent approval where a second maintainer is available, dismissal of stale approvals after new commits, resolution of review conversations, and the CI checks (Python 3.8, Python 3.10, Python 3.12, and Dependency vulnerability audit). Require branches to be up to date before merging where practical, and continue to block force pushes and branch deletion. Verify the effective rules in **Settings → Rules → Rulesets** after saving.
- **Workflow permissions:** Keep the repository default workflow token permission read-only. Grant write permissions only to the individual job that needs them, and require approval for workflows from outside contributors.
- **Network egress:** For high-assurance deployments, enforce outbound destination restrictions at the host, container, firewall, or managed proxy layer. Application-level URL validation and repository documentation do not enforce infrastructure network policy.

Availability of secret scanning, push protection, and private reporting depends on repository visibility and GitHub plan. Repository documentation does not itself enable account-level protections; an owner or administrator must configure and verify these settings.
