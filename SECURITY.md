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
