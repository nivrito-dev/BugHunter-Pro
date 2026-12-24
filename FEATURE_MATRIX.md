# Feature Preservation Matrix (baseline v9.1.0, commit 987b4dc)

Baseline tests: 162 ran, OK. Current: 172 tests OK, live retest example.com 73/C. Version: v9.1.0 (unchanged).

| Sector | Classification | Risk | Capability | After |
| --- | --- | --- | --- | --- |
| 01 | PASSIVE | low | DNS/IP lookup | preserved (172 tests + live retest) |
| 02 | PASSIVE | low | DNSSEC records | preserved (172 tests + live retest) |
| 03 | PASSIVE | low | subdomain discovery, external opt-in | preserved (172 tests + live retest) |
| 04 | PASSIVE | low | headers | preserved (172 tests + live retest) |
| 05 | PASSIVE | low | fingerprint | preserved (172 tests + live retest) |
| 06 | SENSITIVE_DATA_INSPECTION | high | database exposure indicators | preserved (172 tests + live retest) |
| 07 | PASSIVE | medium | access-control indicators | preserved (172 tests + live retest) |
| 08 | PASSIVE | medium | API surface | preserved (172 tests + live retest) |
| 12 | PASSIVE | low | TLS | preserved (172 tests + live retest) |
| 13 | PASSIVE | low | robots/sitemap | preserved (172 tests + live retest) |
| 14 | PASSIVE | low | cookies | preserved (172 tests + live retest) |
| 15 | PASSIVE | low | CORS | preserved (172 tests + live retest) |
| 16 | CONTROLLED_ACTIVE | medium | HTTP methods probe | preserved (172 tests + live retest) |
| 17 | SENSITIVE_DATA_INSPECTION | high | sensitive file exposure, no content collection | preserved (172 tests + live retest) |
| 18 | PASSIVE | low | email DNS | preserved (172 tests + live retest) |
| 19 | CONTROLLED_ACTIVE | medium | host header probe | preserved (172 tests + live retest) |
| 20 | PASSIVE | low | cache headers | preserved (172 tests + live retest) |
| 21 | CONTROLLED_ACTIVE | medium | open redirect probe | preserved (172 tests + live retest) |
| 22 | PASSIVE | low | https redirect | preserved (172 tests + live retest) |
| 23 | CONTROLLED_ACTIVE | medium | directory fuzzing | preserved (172 tests + live retest) |
| 24 | SENSITIVE_DATA_INSPECTION | medium | robots secrets | preserved (172 tests + live retest) |
| 25 | INFRASTRUCTURE_TEST | high | port scan | preserved (172 tests + live retest) |
| 26 | SENSITIVE_DATA_INSPECTION | medium | JS secret scan, masked evidence | preserved (172 tests + live retest) |
| 27 | PASSIVE | medium | takeover fingerprints | preserved (172 tests + live retest) |
| 28 | SENSITIVE_DATA_INSPECTION | high | recovery files | preserved (172 tests + live retest) |
| 29 | CONTROLLED_ACTIVE | high | deep probe | preserved (172 tests + live retest) |
| 30 | PASSIVE | low | CMS fingerprint | preserved (172 tests + live retest) |
| 33 | CONTROLLED_ACTIVE | high | SQLi indicators | preserved (172 tests + live retest) |
| 34 | CONTROLLED_ACTIVE | high | XSS indicators | preserved (172 tests + live retest) |
| 35 | PASSIVE | medium | CSRF indicators | preserved (172 tests + live retest) |
| 36 | CONTROLLED_ACTIVE | high | SSRF indicators | preserved (172 tests + live retest) |
| 37 | MANUAL_ONLY | high | IDOR needs two accounts | preserved (172 tests + live retest) |
| 38 | PASSIVE | medium | auth surface | preserved (172 tests + live retest) |
| 39 | PASSIVE | medium | session cookies | preserved (172 tests + live retest) |
| 40 | PASSIVE | medium | JWT/OAuth surface | preserved (172 tests + live retest) |
| 41 | MANUAL_ONLY | high | reset/2FA manual | preserved (172 tests + live retest) |
| 42 | MANUAL_ONLY | high | rate limit manual | preserved (172 tests + live retest) |
| 43 | MANUAL_ONLY | high | upload manual | preserved (172 tests + live retest) |
| 44 | CONTROLLED_ACTIVE | high | cmd/SSTI indicators | preserved (172 tests + live retest) |
| 45 | CONTROLLED_ACTIVE | high | XXE indicators | preserved (172 tests + live retest) |
| 46 | CONTROLLED_ACTIVE | high | traversal indicators | preserved (172 tests + live retest) |
| 47 | PASSIVE | low | clickjacking | preserved (172 tests + live retest) |
| 48 | CONTROLLED_ACTIVE | medium | CRLF probe | preserved (172 tests + live retest) |
| 49 | MANUAL_ONLY | high | mass assignment manual | preserved (172 tests + live retest) |
| 50 | PASSIVE | medium | GraphQL surface | preserved (172 tests + live retest) |
| 51 | PASSIVE | medium | WebSocket surface | preserved (172 tests + live retest) |
| 52 | PASSIVE | low | CVE/library, OSV opt-in | preserved (172 tests + live retest) |
| 53 | PASSIVE | low | WAF fingerprint | preserved (172 tests + live retest) |
| 54 | SENSITIVE_DATA_INSPECTION | medium | info disclosure | preserved (172 tests + live retest) |
| 55 | MANUAL_ONLY | medium | business logic manual | preserved (172 tests + live retest) |
| 56 | SENSITIVE_DATA_INSPECTION | high | git/backup leak indicators | preserved (172 tests + live retest) |
| 57 | CONTROLLED_ACTIVE | medium | param discovery | preserved (172 tests + live retest) |
| 58 | CONTROLLED_ACTIVE | high | cache poisoning probe | preserved (172 tests + live retest) |
| 59 | PASSIVE | medium | deserialization indicators | preserved (172 tests + live retest) |
| 60 | CONTROLLED_ACTIVE | medium | advanced combined | preserved (172 tests + live retest) |
| 61 | CONTROLLED_ACTIVE | medium | premium combined | preserved (172 tests + live retest) |

CLI: sector/domain, -d/-s, --full --interval, --sectors, --diff, --apk, --source [--cve], --net [--yes], --screenshot, --authcheck [--yes], --idor [--yes], --doctor, --version, menu 31 Resume.
Modules: core/__init__.py core/advanced.py core/api.py core/apk.py core/authplan.py core/capture.py core/compare.py core/doctor.py core/features.py core/http_client.py core/levels.py core/netinv.py core/orchestrator.py core/parsers.py core/phase14.py core/proof.py core/recon.py core/registry.py core/report.py core/report_trash.py core/scope_guard.py core/secrets.py core/session.py core/source.py core/tls.py 
