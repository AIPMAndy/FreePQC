# Python syntax analysis

Use --python-mode ast for selected Python call-site analysis. Text mode is the default.

The optional analyzer uses Python's standard-library ast parser, never imports or executes the scanned program, and applies a 262,144-character and 50,000-node limit. Parse failure or a reached limit falls back to text scanning, increments python_ast_fallbacks, and marks the scan incomplete.

## Supported examples

- Aliased imports of cryptography RSA, DH, EC, Ed25519/Ed448 and X25519/X448 APIs.
- Selected PyCryptodome RSA/ECC/DSA, signature, symmetric and hash APIs.
- hashlib known hash constructors and literal names passed to hashlib.new.
- Explicit literal algorithm/algorithms keyword arguments of PyJWT and python-jose encode/decode.
- Known library imports are inventory signals, not proof of execution.

## Limitations

Only unambiguous module-level import bindings are resolved. Bindings shadowed anywhere in the parsed file are excluded conservatively. Nested imports, star imports, re-exports, reflection, dynamic algorithm selection, framework abstractions, arbitrary literals, runtime behavior and many cryptographic APIs are not resolved. Import names can refer to different packages at runtime. AST analysis does not prove actual deployment or security. A clean AST scan is not proof of safety. For broader text coverage, run the default mode as a separate scan.

Reports distinguish analysis_method (python-ast or text), python_mode, python_ast_files and python_ast_fallbacks. Do not interpret high review priority as verified exploitability.
