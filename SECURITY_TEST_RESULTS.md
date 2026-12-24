# Security Test Results
Starting commit: 6850d46 | Version: v9.1.0 | Platform tested: Termux/Android aarch64, Python 3.14.10 | Tests: 186 OK (python3 -m unittest discover tests)

186 passed, 0 failed/skipped. Covers: dual-gate sectors 23/29/56 all contexts, OSV allowlist, no direct requests/shell/pickle in source, checkpoint target/schema validation, secret masking, scope/redirect/DNS pinning, budget/rate/circuit breaker, capture overflow.
