# Threat model and scanner limitations

## Purpose

FreePQC helps developers inventory visible cryptographic signals in a source repository so they can decide where a qualified post-quantum migration assessment should begin.

It is a discovery aid, not a cryptographic audit, penetration test, compliance assessment, or proof of quantum safety.

## In scope

- Visible algorithm and API references in supported text source files.
- Common application configuration and dependency manifest references.
- Evidence location (file and line) for each pattern match.
- Local Markdown, JSON, SARIF, migration worklist and unverified source-marker review inventory generation.
- Optional, bounded Python AST analysis for a documented subset of cryptographic API calls.

## Out of scope in version 0.5

- Binary analysis and executable reverse engineering.
- Runtime tracing, network traffic inspection, and TLS handshake analysis.
- Cloud control planes, HSMs, KMS products, certificate authorities, and external services.
- Generated code, minified bundles, vendored directories, and files excluded by the scanner.
- Dynamic algorithm selection, reflection, custom wrappers, and indirect dependencies.
- Cryptographic implementation correctness, key sizes, entropy, protocol design, or exploitability.
- Automated production migration.

## Risk interpretation

RSA, finite-field Diffie-Hellman, and common elliptic-curve key-establishment and signature schemes are high-priority inventory signals because Shor's algorithm is relevant to their underlying mathematical problems at a sufficiently capable fault-tolerant quantum scale.

MD5 and SHA-1 are reported separately as legacy cryptography. Their known collision weaknesses are not evidence of a quantum break.

TLS version strings do not prove whether a deployment supports post-quantum or hybrid key establishment. The actual library, negotiated groups, certificate chain, and runtime configuration must be inspected.

PQC algorithm names are inventory markers only. A match does not establish that an implementation is correct, validated, interoperable, or configured securely.

## Data protection

- All scanning happens locally.
- No network requests are made.
- Source contents are not uploaded.
- Common private-key and certificate-container file types, plus common secrets directories, are skipped by default.
- Evidence stores matched algorithm markers rather than entire source lines.
- Default resource bounds are 100,000 observed directory entries, 2,000 candidate files, 1 MB per file, 32 MB total input, and 5,000 findings. A reached limit marks the scan incomplete.
- Reports include algorithm/API markers, line numbers and relative paths. This metadata may be sensitive and should be handled according to the repository's data classification. They do not include an absolute checkout path.

## Recommended human review

For each high-priority signal, determine:
1. Which protocol or product path uses the algorithm?
2. Is the use for key establishment, digital signatures, identity, or another purpose?
3. What is the sensitivity and required confidentiality lifetime of the protected data?
4. Which dependency and version provides the implementation?
5. Does the deployed protocol support an approved post-quantum or hybrid transition?
6. What are the interoperability, performance, operational, and rollback requirements?

Never replace cryptographic algorithms by search-and-replace. Use standards-based, maintained implementations and qualified security review.

See [coverage and limits](COVERAGE.md). Use a stable, isolated checkout. Filesystem metadata checks and link avoidance are not a security sandbox against concurrent adversarial changes.

## Offline baseline comparison

The comparison command accepts only explicitly selected, bounded JSON reports. It does not rescan code or authenticate reports. Trust and review the baseline, verify the project and scan scope, and protect relative path metadata. See [baseline comparison](BASELINE.md).

## Report location safety

Candidate files with unrepresentable relative paths are skipped before reading and cause an incomplete scan. The review inventory groups unverified source markers, omits raw matched evidence and leaves business-context fields null. It does not verify assets, project identity, deployment or migration priority. See [inventory](INVENTORY.md).
