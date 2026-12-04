# Security Policy

## Scope

FreePQC is an early-stage, local-first pattern scanner. It is not a cryptographic audit tool and must not be used as the sole basis for security, compliance, or migration decisions.

## Reporting a vulnerability

Please do not publish exploit details, credentials, private keys, customer source code, or sensitive reports in a public issue.

Use GitHub's private vulnerability reporting for this repository if enabled. Otherwise, contact the repository maintainer through the contact details on the AIPMAndy GitHub profile and provide:
- A concise description and impact.
- The affected version or commit.
- Reproduction steps using a minimal, non-sensitive example.
- Any proposed mitigation.

Do not attach real private keys or production secrets.

## Data handling

- The scanner runs locally and makes no network requests.
- Source files are not uploaded by FreePQC.
- Private-key and certificate-container file extensions are skipped by default.
- Common environment and credential filenames, embedded PEM private-key blocks, and non-regular files are skipped. These checks are not a comprehensive secret detector.
- Reports contain relative file paths and algorithm/API markers; SARIF does not include an absolute checkout path. Treat reports as sensitive. Only upload reports after explicit review.

## Cryptographic guidance

Do not implement custom cryptographic algorithms. Use maintained, standards-based libraries, verify protocol support, and obtain qualified security review before production migration.

## Report and parser safety

New report files are created exclusively with owner-only permissions on POSIX (subject to filesystem semantics). Existing files are not overwritten. AST analysis has input-size and node-count limits and does not execute scanned source. No secret detector is comprehensive; report metadata may remain sensitive.

Explicit targets inside known sensitive directories are refused. Coverage summaries omit excluded paths and raw exception messages. See [coverage and limits](docs/COVERAGE.md); scan only an isolated, stable checkout with least privilege. Metadata checks are not a sandbox against concurrently malicious filesystem mutation.

Use only trusted, reviewed JSON reports for offline baseline comparison. The scope fingerprint is not authentication; input size, metadata and path checks do not establish provenance. See [baseline comparison](docs/BASELINE.md).

Unrepresentable relative candidate paths are skipped before reading and reported as incomplete without echoing the skipped name. The inventory export omits raw evidence but still includes relative paths and rule metadata; keep it local and treat it as sensitive. It is not a verified deployment or business-risk inventory.
