# Changelog

## 0.5.0 — Machine-readable migration review inventory

- Add a local JSON review template with stable rule/file groups, line-level evidence locations, analysis method, confidence, and explicit unverified status.
- Leave deployment, owner, business context, confidentiality/signature lifetime, migration lead time and priority fields null; omit raw matched evidence.
- Preserve incomplete scan and coverage metadata, and support existing CLI gates and exclusive output.
- Skip unrepresentable candidate paths before reading, mark the scan incomplete, and reject such reports in baseline comparison. Avoid unsafe root labels.
- Add structured inventory, privacy, Unicode and hostile-filename regression tests.

## 0.4.0 — Offline baseline comparison

- Add a local JSON-report comparison command with a reviewed-baseline CI gate.
- Compare marker counts independently of source line shifts; retain multiplicity and distinguish additions from removals.
- Reject incomplete, mismatched-version, mismatched-scope and malformed reports; bound input size and do not repeat raw evidence.
- Include coverage-count deltas and reject contradictory coverage metadata.
- Fingerprint effective scan settings without exporting raw exclusion patterns. Scope compatibility is not provenance or authentication.

## 0.3.1 — Auditable scan scope and bounded traversal

- Bound directory enumeration independently of candidate files; report configured limits and observed scope counts in every format.
- Distinguish intentional exclusions, unsupported input, processing errors, detected file changes and incomplete reasons.
- Refuse explicit targets inside known sensitive directories; extend common credential/key-file exclusions and skip stable Windows reparse points.
- Add file identity and metadata checks around reads; do not analyze a detected changing file.
- Preserve candidate accounting and CI incomplete-scan behavior; document isolation requirements.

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
