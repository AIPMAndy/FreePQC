"""Optional bounded, conservative Python syntax analysis. Never executes source."""

from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass


MAX_AST_CHARS = 262_144
MAX_AST_NODES = 50_000

# Fully qualified API names, not arbitrary text or user-provided arguments.
ASYM = "cryptography.hazmat.primitives.asymmetric."
CIPHER = "cryptography.hazmat.primitives.ciphers."
CALL_RULES = {
    ASYM + "rsa.generate_private_key": "PQC-001",
    ASYM + "rsa.RSAPublicNumbers": "PQC-001",
    ASYM + "rsa.RSAPrivateNumbers": "PQC-001",
    ASYM + "dh.generate_parameters": "PQC-002",
    ASYM + "dh.DHParameterNumbers": "PQC-002",
    ASYM + "ec.generate_private_key": "PQC-003",
    ASYM + "ec.derive_private_key": "PQC-003",
    ASYM + "ec.ECDH": "PQC-003",
    ASYM + "ec.ECDSA": "PQC-004",
    ASYM + "dsa.generate_private_key": "PQC-004",
    "Crypto.PublicKey.RSA.generate": "PQC-001",
    "Crypto.PublicKey.RSA.import_key": "PQC-001",
    "Crypto.PublicKey.ECC.generate": "PQC-003",
    "Crypto.PublicKey.ECC.import_key": "PQC-003",
    "Crypto.PublicKey.DSA.generate": "PQC-004",
    "Crypto.Signature.pkcs1_15.new": "PQC-006",
    "Crypto.Signature.pss.new": "PQC-006",
    "Crypto.Signature.DSS.new": "PQC-004",
    "Crypto.Hash.MD5.new": "CRYPTO-001",
    "Crypto.Hash.SHA1.new": "CRYPTO-001",
    "hashlib.md5": "CRYPTO-001",
    "hashlib.sha1": "CRYPTO-001",
    "Crypto.Cipher.AES.new": "CRYPTO-004",
    "Crypto.Cipher.ChaCha20.new": "CRYPTO-004",
    CIPHER + "algorithms.AES": "CRYPTO-004",
    CIPHER + "algorithms.ChaCha20": "CRYPTO-004",
    CIPHER + "aead.AESGCM": "CRYPTO-004",
    CIPHER + "aead.ChaCha20Poly1305": "CRYPTO-004",
    "hashlib.sha256": "CRYPTO-004",
    "hashlib.sha384": "CRYPTO-004",
    "hashlib.sha512": "CRYPTO-004",
    "hashlib.sha3_256": "CRYPTO-004",
    "hashlib.sha3_384": "CRYPTO-004",
    "hashlib.sha3_512": "CRYPTO-004",
}
for family, class_name, rule_id in (
    ("x25519", "X25519", "PQC-003"),
    ("x448", "X448", "PQC-003"),
    ("ed25519", "Ed25519", "PQC-004"),
    ("ed448", "Ed448", "PQC-004"),
):
    for suffix in ("PrivateKey.generate", "PrivateKey.from_private_bytes", "PublicKey.from_public_bytes"):
        CALL_RULES[ASYM + family + "." + class_name + suffix] = rule_id

HASH_RULES = {
    "md5": "CRYPTO-001", "sha1": "CRYPTO-001",
    "sha256": "CRYPTO-004", "sha384": "CRYPTO-004", "sha512": "CRYPTO-004",
    "sha3_256": "CRYPTO-004", "sha3_384": "CRYPTO-004", "sha3_512": "CRYPTO-004",
}
JWT_RULES = {
    "RS256": "PQC-006", "RS384": "PQC-006", "RS512": "PQC-006",
    "PS256": "PQC-006", "PS384": "PQC-006", "PS512": "PQC-006",
    "ES256": "PQC-004", "ES384": "PQC-004", "ES512": "PQC-004", "EdDSA": "PQC-004",
    "HS256": "CRYPTO-004", "HS384": "CRYPTO-004", "HS512": "CRYPTO-004",
}
LIBRARIES = {"cryptography", "Crypto", "hashlib", "jwt", "jose", "oqs", "nacl"}


@dataclass(frozen=True)
class PythonSignal:
    rule_id: str
    line: int
    evidence: str


def _import_bindings(node: ast.AST):
    if isinstance(node, ast.Import):
        for alias in node.names:
            yield alias.asname or alias.name.split(".")[0], (
                alias.name if alias.asname else alias.name.split(".")[0]
            )
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            if alias.name == "*":
                yield "*", ""
            else:
                qualified = (node.module + "." + alias.name) if node.module and not node.level else ""
                yield alias.asname or alias.name, qualified


def _qualified(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in aliases:
        return ".".join([aliases[node.id], *reversed(parts)])
    return None


def _literal_values(node: ast.AST):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, (ast.List, ast.Tuple)):
        for element in node.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                yield element.value


def analyze_python(source: str) -> tuple[PythonSignal, ...] | None:
    """Return static call/import markers, or None when AST analysis is unavailable.

    Only unambiguous module-level imports are resolved. If any scope shadows a
    binding, decline to resolve that binding rather than guess runtime behavior.
    This deliberately trades recall for precision. No source is imported or run.
    """
    if len(source) > MAX_AST_CHARS:
        return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    nodes = []
    for node in ast.walk(tree):
        nodes.append(node)
        if len(nodes) > MAX_AST_NODES:
            return None
    top_imports = {
        id(node) for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
    }
    bindings: dict[str, set[str]] = defaultdict(set)
    shadowed: set[str] = set()
    signals: set[PythonSignal] = set()
    star_import = False
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for name, qualified in _import_bindings(node):
                if name == "*":
                    star_import = True
                elif id(node) in top_imports:
                    bindings[name].add(qualified)
                else:
                    shadowed.add(name)
                library = qualified.split(".")[0]
                if library in LIBRARIES:
                    signals.add(PythonSignal("CRYPTO-003", node.lineno, library))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(node.id)
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            shadowed.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            shadowed.add(node.rest)
    aliases = {
        name: next(iter(values))
        for name, values in bindings.items()
        if name not in shadowed and len(values) == 1 and "" not in values
    }
    if star_import:
        aliases = {}

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        qualified = _qualified(node.func, aliases)
        if qualified is None:
            continue
        if qualified in CALL_RULES:
            signals.add(PythonSignal(CALL_RULES[qualified], node.lineno, qualified))
        elif qualified == "hashlib.new":
            args = node.args[:1] + [kw.value for kw in node.keywords if kw.arg == "name"]
            for arg in args:
                for name in _literal_values(arg):
                    normalized = name.lower().replace("-", "")
                    if normalized in HASH_RULES:
                        signals.add(PythonSignal(HASH_RULES[normalized], node.lineno,
                                                 "hashlib.new:" + normalized))
        elif qualified in {"jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"}:
            for kw in node.keywords:
                if kw.arg in {"algorithm", "algorithms"}:
                    for name in _literal_values(kw.value):
                        if name in JWT_RULES:
                            signals.add(PythonSignal(JWT_RULES[name], node.lineno,
                                                     qualified + ":" + name))
    return tuple(sorted(signals, key=lambda signal: (signal.line, signal.rule_id, signal.evidence)))
