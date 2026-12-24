# Feature Preservation Matrix
Starting commit: 6850d46 | Version: v9.2.0 (starting v9.1.0) | Platform tested: Termux/Android aarch64, Python 3.14.10 | Tests: 186 OK (python3 -m unittest discover tests)

All 54 sectors, CLI modes, combined/full scans, resume, reports (JSON/MD/HTML), --apk, --source/--cve, --net, --authcheck, --idor, --doctor preserved. Nothing removed; sector 23/29 now also need BH_SENSITIVE, 56 also BH_ACTIVE. See FEATURE_MATRIX.md.
