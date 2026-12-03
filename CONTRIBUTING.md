# Contributing

Thanks for helping improve FreePQC.

## Development setup

Requires Python 3.10+.

    git clone https://github.com/AIPMAndy/FreePQC.git
    cd FreePQC
    python -m pip install -e ".[dev]"
    pytest -q

## Contribution principles

1. Every detection rule should have a clear purpose, a stable rule ID, and a test fixture.
2. Prefer high-signal patterns over broad keyword matching.
3. Explain false-positive and false-negative trade-offs.
4. Keep the scanner local-first. Do not add network calls or upload scanned source.
5. Never read or print private-key material. Add sensitive file types to the skip list when appropriate.
6. Separate post-quantum migration signals from unrelated legacy cryptographic weaknesses.
7. Do not describe a pattern match as proof of exploitability or compliance.

## Pull requests

Include:
- The problem being solved.
- Example code or configuration that should be detected.
- Expected finding and rationale.
- Tests covering both positive and negative cases.
- Any limitations or migration guidance changes.
