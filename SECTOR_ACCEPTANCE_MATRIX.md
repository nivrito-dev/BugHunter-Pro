# Sector Acceptance Matrix
Starting commit: 6850d46 | Version: v9.2.0 (starting v9.1.0) | Platform tested: Termux/Android aarch64, Python 3.14.10 | Tests: 186 OK (python3 -m unittest discover tests)

| Sector | Authorization | Risk | Scope |
|---|---|---|---|
| 01 | PASSIVE | low | DNS/IP lookup |
| 02 | PASSIVE | low | DNSSEC records |
| 03 | PASSIVE | low | subdomain discovery, external opt-in |
| 04 | PASSIVE | low | headers |
| 05 | PASSIVE | low | fingerprint |
| 06 | SENSITIVE_DATA_INSPECTION | high | database exposure indicators |
| 07 | PASSIVE | medium | access-control indicators |
| 08 | PASSIVE | medium | API surface |
| 12 | PASSIVE | low | TLS |
| 13 | PASSIVE | low | robots/sitemap |
| 14 | PASSIVE | low | cookies |
| 15 | PASSIVE | low | CORS |
| 16 | CONTROLLED_ACTIVE | medium | HTTP methods probe |
| 17 | SENSITIVE_DATA_INSPECTION | high | sensitive file exposure, no content collection |
| 18 | PASSIVE | low | email DNS |
| 19 | CONTROLLED_ACTIVE | medium | host header probe |
| 20 | PASSIVE | low | cache headers |
| 21 | CONTROLLED_ACTIVE | medium | open redirect probe |
| 22 | PASSIVE | low | https redirect |
| 23 | CONTROLLED_ACTIVE+SENSITIVE_DATA_INSPECTION | medium | directory fuzzing |
| 24 | SENSITIVE_DATA_INSPECTION | medium | robots secrets |
| 25 | INFRASTRUCTURE_TEST | high | port scan |
| 26 | SENSITIVE_DATA_INSPECTION | medium | JS secret scan, masked evidence |
| 27 | PASSIVE | medium | takeover fingerprints |
| 28 | SENSITIVE_DATA_INSPECTION | high | recovery files |
| 29 | CONTROLLED_ACTIVE+SENSITIVE_DATA_INSPECTION | high | deep probe |
| 30 | PASSIVE | low | CMS fingerprint |
| 33 | CONTROLLED_ACTIVE | high | SQLi indicators |
| 34 | CONTROLLED_ACTIVE | high | XSS indicators |
| 35 | PASSIVE | medium | CSRF indicators |
| 36 | CONTROLLED_ACTIVE | high | SSRF indicators |
| 37 | MANUAL_ONLY | high | IDOR needs two accounts |
| 38 | PASSIVE | medium | auth surface |
| 39 | PASSIVE | medium | session cookies |
| 40 | PASSIVE | medium | JWT/OAuth surface |
| 41 | MANUAL_ONLY | high | reset/2FA manual |
| 42 | MANUAL_ONLY | high | rate limit manual |
| 43 | MANUAL_ONLY | high | upload manual |
| 44 | CONTROLLED_ACTIVE | high | cmd/SSTI indicators |
| 45 | CONTROLLED_ACTIVE | high | XXE indicators |
| 46 | CONTROLLED_ACTIVE | high | traversal indicators |
| 47 | PASSIVE | low | clickjacking |
| 48 | CONTROLLED_ACTIVE | medium | CRLF probe |
| 49 | MANUAL_ONLY | high | mass assignment manual |
| 50 | PASSIVE | medium | GraphQL surface |
| 51 | PASSIVE | medium | WebSocket surface |
| 52 | PASSIVE | low | CVE/library, OSV opt-in |
| 53 | PASSIVE | low | WAF fingerprint |
| 54 | SENSITIVE_DATA_INSPECTION | medium | info disclosure |
| 55 | MANUAL_ONLY | medium | business logic manual |
| 56 | SENSITIVE_DATA_INSPECTION+CONTROLLED_ACTIVE | high | git/backup leak indicators |
| 57 | CONTROLLED_ACTIVE | medium | param discovery |
| 58 | CONTROLLED_ACTIVE | high | cache poisoning probe |
| 59 | PASSIVE | medium | deserialization indicators |
| 60 | CONTROLLED_ACTIVE | medium | advanced combined |
| 61 | CONTROLLED_ACTIVE | medium | premium combined |

54 sectors + 60/61 combined. MANUAL sectors never auto-run. Unknown sectors fail closed.
