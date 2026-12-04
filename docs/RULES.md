# Detection rules

FreePQC uses deterministic text patterns to find places that deserve human review. A rule match is an inventory signal, not a vulnerability verdict.

## Severity and confidence

- **High** means the matched public-key family should be prioritised in a migration inventory. It does not mean a practical quantum attack exists today or that the code is exploitable.
- **Medium** means a separate legacy-cryptography issue deserves review.
- **Info** means the scanner found a protocol, dependency, PQC, symmetric-cipher, or hash marker. It does not establish actual runtime use.
- **Confidence** describes confidence in the text match, not confidence that a production system is vulnerable.

## Rule catalogue

| Rule | What it detects | Why it matters | What to verify |
|---|---|---|---|
| PQC-001 | RSA key APIs, key identifiers and key-establishment markers | Shor's algorithm is relevant to integer factorisation | Actual key purpose, protocol, key lifecycle, dependencies and migration path |
| PQC-002 | Finite-field Diffie–Hellman markers | Shor's algorithm is relevant to discrete logarithms | Negotiated groups, protocol support and transition plan |
| PQC-003 | ECDH, X25519, common curves and related APIs | Shor's algorithm is relevant to elliptic-curve discrete logarithms | Actual key-establishment use and supported hybrid transition |
| PQC-004 | ECDSA, EdDSA, Ed25519 and common signature identifiers | Classical public-key signatures need a post-quantum migration plan | Signing and verification paths, certificates, identity and software updates |
| PQC-005 | ML-KEM, ML-DSA, SLH-DSA and predecessor names | Helps inventory migration work already in progress | Exact standard, parameter set, provider, implementation validation and protocol integration |
| PQC-006 | RSA signature algorithms such as SHA256withRSA, RSASSA-PSS, RS256 and ssh-rsa | Shor-relevant classical RSA signatures need a post-quantum migration plan | Signing and verification paths, certificates, identity and software-update trust roots |
| CRYPTO-001 | MD5 and SHA-1 | Separate, known classical collision weaknesses | Whether used for integrity, signatures, certificates or password storage |
| CRYPTO-002 | TLS / SSL version strings | Protocol version alone does not prove PQC or hybrid support | TLS library, negotiated groups, certificate chain and deployed configuration |
| CRYPTO-003 | Common cryptographic library names | Helps locate dependencies that may need vendor review | Exact version, enabled algorithms, transitive dependencies and vendor roadmap |
| CRYPTO-004 | AES, ChaCha20, SHA-2 and SHA-3 markers | Symmetric and hash primitives need a separate quantum-margin review | Key length, mode, use case and current standards |

## Important distinctions

1. Shor's algorithm is relevant to RSA, finite-field DH, and common elliptic-curve public-key systems at a sufficiently capable fault-tolerant quantum scale.
2. Shor's algorithm does not directly break AES, ChaCha20, SHA-2, or SHA-3. Generic quantum search can change brute-force security margins; the correct assessment depends on key length and use.
3. MD5 and SHA-1 are flagged for their known classical weaknesses, not because this scanner claims quantum computers have broken them.
4. A string such as ML-KEM-768 is only a marker. It does not prove the algorithm is correctly implemented, validated, negotiated, or deployed.
5. A TLS 1.3 marker does not prove that a particular connection uses a post-quantum or hybrid key-establishment group.

## False positives and false negatives

Patterns can match comments, tests, examples, documentation-like configuration, dead code, or unused dependencies. Review the file and line in context.

The scanner may miss:
- Dynamically selected algorithms and reflection.
- Wrapper functions and indirect or transitive dependencies.
- Generated, minified, binary, or unsupported file types.
- Runtime settings, HSM/KMS services, certificates, network handshakes, and third-party systems.
- Algorithms hidden behind proprietary libraries or remote APIs.

The scanner records the matched marker rather than the full source line to reduce accidental disclosure of adjacent values. File paths and marker names can still be sensitive; protect exported reports accordingly.

## Adding a rule

A new rule should include:
- A stable rule ID and a narrowly scoped pattern.
- A clear explanation of the cryptographic role and why it matters.
- A recommendation that does not overstate what a text match proves.
- Positive and negative test fixtures.
- An explanation of likely false positives and false negatives.

See [CONTRIBUTING.md](../CONTRIBUTING.md).

## v0.2 coverage additions

Node.js RSA key-generation calls, common JWT RSA/PSS identifiers, Java signature names, Go standard crypto imports, SSH group markers and named hybrid key-establishment markers are recognized where the literal markers appear. A hybrid marker can appear beside classical markers; neither proves actual negotiation. Generic ECC key creation does not establish the key's purpose. Detection remains text-based and intentionally incomplete.

## Optional Python AST mode

See [Python syntax analysis](AST.md) for supported APIs, evidence methods, fallback behavior and limitations.
