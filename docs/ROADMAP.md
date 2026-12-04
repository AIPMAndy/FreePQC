# Roadmap

This roadmap is a working plan, not a promise of delivery dates.

## v0.1 — Local inventory MVP

- [x] Local source and configuration scanning.
- [x] High-priority markers for RSA, finite-field DH, ECC/ECDH, and classical signatures.
- [x] Separate legacy MD5/SHA-1 signals.
- [x] PQC marker and cryptographic dependency inventory.
- [x] Markdown and JSON reports.
- [x] CLI exit code for CI thresholds.
- [x] Tests and GitHub Actions CI.
- [x] Skip common private-key containers and sensitive directories by default.
- [x] Bound file count, per-file bytes, total bytes, and finding count.
- [x] Report incomplete scans and support a CI exit gate.
- [x] Account for observed exclusions, skip reasons and incomplete causes across reports; bound directory enumeration.
- [x] Store matched markers rather than full source lines as evidence.
- [x] Inventory symmetric ciphers and modern hashes separately from PQC findings.

## v0.2 — Better coverage and explainability

- [x] Add opt-in Python AST analysis for selected cryptographic calls and imported aliases.
- Add structured analyzers for more languages and cryptographic APIs.
- Add configuration-aware detection for common TLS, SSH, certificate, and KMS settings.
- Add rule documentation with positive and negative examples.
- [x] Export SARIF 2.1.0 for optional GitHub Code Scanning review.
- [x] Expand API markers and harden resource bounds and private-key handling.
- [x] Add offline comparison of compatible reviewed JSON baselines and an optional new-marker CI gate.
- Add reviewed ignore-file support and richer provenance tracking.
- Add machine-readable dependency inventory.

## v0.3 — Migration planning

- [x] Generate an evidence-linked initial migration worklist.
- Add verified runtime and protocol inventory.
- Add validated business-context inputs and scenario-based migration prioritization; the export currently provides null placeholders only.
- [x] Export machine-readable source-marker review groups with stable IDs, scope metadata and unfilled business-context fields.
- Add reviewed inventory import/reconciliation and verified asset records.
- Add validated-library and vendor-support reference catalogue.
- Add hybrid migration readiness questions without claiming automatic compliance.

## Later — Enterprise workflows

- Repository and organisation inventory.
- Continuous monitoring and change detection.
- Review workflows, ownership, and remediation tracking.
- Optional AI explanations with local redaction and explicit user control.
- Integrations with ticketing and security management systems.

## Non-goals

- Inventing cryptographic algorithms.
- Replacing expert cryptographic review.
- Claiming that a clean scan means quantum-safe.
- Uploading customer source code by default.
