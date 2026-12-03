# Changelog

## 0.3.0 — Optional Python AST analysis

- Add bounded static analysis for selected Python cryptographic APIs and aliases.
- Distinguish syntax-aware findings from text markers and report parser fallbacks.
- Keep text scanning as default and mark AST fallbacks incomplete.
- Escape the Markdown scan root and create report files with owner-only permissions on POSIX.
- Add positive, negative and failure-path regression tests.

## 0.2.1 — Independent acceptance fixes

- Refuse to overwrite existing report files and symlinks.
- Apply exclude patterns to explicit single-file scans.
- Detect spaced Java and Node.js API calls without storing adjacent argument values.
- Separate RSA digital-signature findings from ECDSA/EdDSA findings.
- Escape untrusted file paths in Markdown reports and migration worklists.
- Mark directory traversal errors as incomplete scans.
- Remove absolute local checkout paths from SARIF, JSON, and Markdown reports.
- Classify `ssh-rsa` as an RSA signature marker and improve explicit-file exclude glob matching.

## 0.2.0 — Engineering workflow and migration triage

- SARIF 2.1.0 and evidence-linked migration worklists.
- More Java, Node.js, JWT, Go, SSH and hybrid PQC markers.
- Deterministic traversal, non-regular file checks, bounded reads including skipped binary input, and embedded private-key skipping.
- Incomplete-scan reporting for oversized and unreadable files.
- Regression tests and CI workflow documentation.

## 0.1.0 — Initial public MVP

- Local-first source and configuration scanner.
- RSA, finite-field DH, ECC/ECDH, and classical signature markers.
- Separate legacy MD5/SHA-1, PQC marker, TLS, and cryptographic library signals.
- Markdown and JSON reports.
- CI threshold exit codes.
- Sensitive key-container files skipped by default.
- Tests and GitHub Actions CI.
- Bilingual README and project landing page.
