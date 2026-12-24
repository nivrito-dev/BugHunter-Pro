# Platform Verification Matrix
Starting commit: 6850d46 | Version: v9.2.0 (starting v9.1.0) | Platform tested: Termux/Android aarch64, Python 3.14.10 | Tests: 186 OK (python3 -m unittest discover tests)

| Platform | Status |
|---|---|
| Termux/Android non-root | VERIFIED (186 tests + live retests) |
| Linux (Ubuntu CI) | VERIFIED, Python 3.11/3.12, commit 330782d |
| Windows (CI) | VERIFIED, Python 3.11/3.12, commit 330782d |
| macOS (CI) | VERIFIED, Python 3.11/3.12, commit 330782d |
| Headless Linux | VERIFIED via Ubuntu CI job |
