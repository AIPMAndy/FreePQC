"""Intentionally vulnerable-looking fixture for scanner tests; not production code."""

import hashlib
from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa, x25519

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
exchange_key = x25519.X25519PrivateKey.generate()
dh_parameters = dh.generate_parameters(generator=2, key_size=2048)
legacy_digest = hashlib.sha1(b"fixture only")
signature_scheme = ec.ECDSA
