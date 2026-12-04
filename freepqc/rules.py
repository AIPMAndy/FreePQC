"""Conservative, evidence-oriented detection rules.

These rules identify code signals for human review. They do not prove exploitability.
"""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: str
    severity: str
    category: str
    algorithm: str
    confidence: str
    message: str
    recommendation: str


RULES = (
    Rule(
        rule_id="PQC-001",
        title="RSA usage",
        pattern=(
            r"\brsaEncryption\b|\bRSA_(?:PUBLIC|PRIVATE|PSS|OAEP)\b|"
            r"\bRSAKeyPair\b|\brsa\.(?:generate_private_key|new|GenerateKey|Sign|Verify)\b|"
            r"(?<=import )rsa\b|(?<=, )rsa\b|"
            r"\bcrypto/rsa\b|"
            r"""KeyPairGenerator\s*\.\s*getInstance\s*\(\s*["'](?P<marker>RSA)["']|"""
            r"""generateKeyPairSync\s*\(\s*["'](?P<marker2>rsa(?:-pss)?)["']|"""
            r"""generateKeyPair\s*\(\s*["'](?P<marker3>rsa(?:-pss)?)["']"""
        ),
        severity="high",
        category="Classical public-key cryptography",
        algorithm="RSA",
        confidence="high",
        message=(
            "RSA is based on integer factorisation. A sufficiently capable, "
            "fault-tolerant quantum computer running Shor's algorithm could "
            "undermine RSA-based key establishment and signatures."
        ),
        recommendation=(
            "Inventory the protocol, key purpose, data lifetime, and all dependent "
            "systems. Plan migration to standards-based post-quantum mechanisms; "
            "test supported hybrid transitions and interoperability. Do not "
            "replace algorithms by search-and-replace."
        ),
    ),
    Rule(
        rule_id="PQC-002",
        title="Finite-field Diffie-Hellman usage",
        pattern=(
            r"\bDiffie[- ]Hellman\b|\bDHParameterSpec\b|\bDH_(?:PUBLIC|PRIVATE)_KEY\b|"
            r"""KeyAgreement\s*\.\s*getInstance\s*\(\s*["'](?P<marker>DH)["']|"""
            r"\bcrypto/dh\b|\bdiffie-hellman-group(?:14|16|18)-sha(?:1|256|512)\b|"
            r"\bdh\.generate_parameters\b"
        ),
        severity="high",
        category="Classical key establishment",
        algorithm="Finite-field DH",
        confidence="high",
        message=(
            "Finite-field Diffie-Hellman relies on the discrete logarithm problem, "
            "which a sufficiently capable quantum computer running Shor's algorithm "
            "could solve."
        ),
        recommendation=(
            "Identify the protocol and negotiated groups, then plan a standards-based "
            "post-quantum key-establishment migration with compatibility and "
            "performance testing."
        ),
    ),
    Rule(
        rule_id="PQC-003",
        title="Elliptic-curve key material or key exchange marker",
        pattern=(
            r"\b(?:ECDH|X25519|X448|Curve25519|secp(?:256k1|256r1|384r1|521r1)|"
            r"prime256v1|P-256|P-384|P-521)\b|"
            r"\belliptic\.P(?:256|384|521)\b|"
            r"\bcrypto/ecdh\b|\becdh-sha2-nistp(?:256|384|521)\b|\bcurve25519-sha256\b|"
            r"\bec\.generate_private_key\b"
        ),
        severity="high",
        category="Classical elliptic-curve cryptography",
        algorithm="ECC / ECDH / ECDSA (actual use requires review)",
        confidence="high",
        message=(
            "Elliptic-curve public-key schemes, including key establishment and signatures, "
            "rely on discrete logarithms over elliptic curves and are in scope for Shor's algorithm."
        ),
        recommendation=(
            "Map the affected protocols and curve choices. Evaluate standardised "
            "post-quantum key establishment such as ML-KEM through maintained, "
            "validated cryptographic libraries and supported protocol profiles."
        ),
    ),
    Rule(
        rule_id="PQC-004",
        title="Classical public-key signature usage",
        pattern=(
            r"\b(?:ECDSA|Ed25519|Ed448|EdDSA|ssh-ed25519|ES256|ES384|ES512)\b|"
            r"\bDSA_(?:PUBLIC|PRIVATE)_KEY\b|"
            r"\b(?:SHA(?:1|224|256|384|512)with(?:ECDSA|DSA))\b|"
            r"\bcrypto/(?:ecdsa|ed25519|dsa)\b|"
            r"\b(?:ecdsa|ed25519)\.(?:SigningKey|VerifyingKey|PrivateKey|PublicKey)\b"
        ),
        severity="high",
        category="Classical digital signatures",
        algorithm="ECDSA / EdDSA / DSA",
        confidence="high",
        message=(
            "The detected classical public-key signature family relies on "
            "mathematical problems that a sufficiently capable quantum computer "
            "running Shor's algorithm could undermine."
        ),
        recommendation=(
            "Identify where signatures are created and verified, including software "
            "updates, identity, certificates, and signed data. Evaluate standardised "
            "post-quantum signatures such as ML-DSA or SLH-DSA with protocol-level "
            "interoperability and lifecycle testing."
        ),
    ),
    Rule(
        rule_id="PQC-006",
        title="RSA digital signature usage",
        pattern=(
            r"\b(?:SHA(?:1|224|256|384|512)withRSA|RSASSA-PSS|RS(?:256|384|512)|PS(?:256|384|512)|ssh-rsa)\b|"
            r"\bcrypto/(?:rsa|rsa-pss)\b"
        ),
        severity="high",
        category="Classical digital signatures",
        algorithm="RSA signatures",
        confidence="high",
        message=(
            "RSA digital signatures rely on integer factorisation and could be "
            "undermined by a sufficiently capable fault-tolerant quantum computer "
            "running Shor's algorithm."
        ),
        recommendation=(
            "Identify signing and verification paths, certificate chains, identity "
            "systems, and software-update trust roots. Evaluate ML-DSA (FIPS 204) "
            "or SLH-DSA (FIPS 205) with protocol, interoperability, key-lifecycle, "
            "and rollback testing."
        ),
    ),
    Rule(
        rule_id="PQC-005",
        title="Post-quantum algorithm marker",
        pattern=(
            r"\bML[-_]?KEM\b|\bKyber(?:-?\d+)?\b|\bML[-_]?DSA\b|"
            r"\bX25519MLKEM768\b|\bSecP256r1MLKEM768\b|"
            r"\bDilithium(?:-?\d+)?\b|\bSLH[-_]?DSA\b|SPHINCS\+"
        ),
        severity="info",
        category="Post-quantum cryptography marker",
        algorithm="ML-KEM / ML-DSA / SLH-DSA or predecessor name",
        confidence="medium",
        message=(
            "A post-quantum algorithm name or predecessor name appears in this file. "
            "This is an inventory signal only; it does not validate the implementation, "
            "parameter set, protocol integration, or security."
        ),
        recommendation=(
            "Verify the exact standard, parameter set, library version, implementation "
            "validation, protocol support, and key lifecycle. Prefer NIST-standardised "
            "FIPS 203, FIPS 204, and FIPS 205 mechanisms where applicable."
        ),
    ),
    Rule(
        rule_id="CRYPTO-001",
        title="Legacy MD5 / SHA-1 hash marker",
        pattern=(
            r"\bMD5\b|\bSHA-?1\b|\bhashlib\.(?:md5|sha1)\b|"
            r"\bcrypto/(?:md5|sha1)\b"
        ),
        severity="medium",
        category="Legacy cryptography (not a PQC finding)",
        algorithm="MD5 / SHA-1",
        confidence="medium",
        message=(
            "MD5 and SHA-1 have well-known classical collision weaknesses. "
            "This is a separate legacy-cryptography concern, not evidence that "
            "quantum computing has broken this repository."
        ),
        recommendation=(
            "Determine whether the hash is used for security-sensitive integrity, "
            "signatures, certificates, or password storage. Select a modern "
            "construction appropriate to the use case; do not treat a plain fast "
            "hash as a password-hashing function."
        ),
    ),
    Rule(
        rule_id="CRYPTO-002",
        title="TLS / SSL protocol configuration marker",
        pattern=r"\bTLSv?1\.[23]\b|\bTLS\s+1\.[23]\b|\bSSLv?3\b",
        severity="info",
        category="Protocol inventory",
        algorithm="TLS / SSL",
        confidence="low",
        message=(
            "A TLS or SSL protocol version reference appears here. The version "
            "string alone does not show whether post-quantum or hybrid key "
            "establishment is supported."
        ),
        recommendation=(
            "Identify the TLS implementation, negotiated groups, certificate and "
            "signature chain, client compatibility, and vendor PQC roadmap. Verify "
            "hybrid support in the actual deployed stack."
        ),
    ),
    Rule(
        rule_id="CRYPTO-003",
        title="Cryptographic library dependency marker",
        pattern=(
            r"\b(?:cryptography|pycryptodome|pyca/cryptography|openssl|node-forge|"
            r"libsodium|bouncycastle|liboqs|oqs-provider|@noble/curves|"
            r"jsonwebtoken|jose|rustls)\b"
        ),
        severity="info",
        category="Cryptographic dependency inventory",
        algorithm="Cryptographic library",
        confidence="low",
        message=(
            "A known cryptographic library or provider name appears in this file. "
            "The scanner cannot determine which algorithms are actually enabled "
            "or used at runtime."
        ),
        recommendation=(
            "Record the exact dependency and version, inspect vendor PQC support, "
            "check maintenance and security advisories, and confirm runtime use "
            "before planning a migration."
        ),
    ),
    Rule(
        rule_id="CRYPTO-004",
        title="Symmetric cipher / modern hash inventory marker",
        pattern=(
            r"\bAES(?:[-_ ]?(?:128|192|256))?(?:[-_ ](?:GCM|CBC|CTR|CCM))?\b|"
            r"\bChaCha20(?:[-_]?Poly1305)?\b|"
            r"\bSHA[-_ ]?(?:256|384|512)\b|\bSHA3[-_ ]?(?:256|384|512)\b"
        ),
        severity="info",
        category="Symmetric cryptography inventory",
        algorithm="AES / ChaCha20 / SHA-2 / SHA-3",
        confidence="low",
        message=(
            "A symmetric cipher or modern hash marker appears here. Shor's algorithm "
            "does not directly break these primitives; generic quantum search can "
            "change brute-force security margins, so key sizes and use cases need context."
        ),
        recommendation=(
            "Inventory the purpose, key length, mode, and protocol. Review current "
            "standards and long-term security margins; do not infer quantum safety or "
            "vulnerability from an algorithm name alone."
        ),
    )
)

COMPILED_RULES = tuple(
    (rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES
)
