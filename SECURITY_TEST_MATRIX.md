# Security Regression Matrix (47 areas, synthetic data only)

186 unit tests OK; live retest example.com 73/C; version v9.1.0 unchanged.
| # | Area | Covered by |
|---|---|---|
| 1 | Sector registry fail-closed | test_registry |
| 2 | Active opt-in gate | test_hardening, test_registry |
| 3 | External provider consent default OFF | test_hardening, test_reporting_privacy |
| 4 | Scope guard exact/subdomain | test_scope_guard |
| 5 | Lookalike domain blocked | test_scope_guard |
| 6 | SSRF private IP blocked | test_http_client |
| 7 | Mixed public/private DNS blocked | test_http_client |
| 8 | DNS pinning validated IP only | test_http_client |
| 9 | Redirect to private blocked | test_http_client |
| 10 | Redirect downgrade/loop capped | test_http_client |
| 11 | Request budget enforced | test_http_client |
| 12 | Gzip decompression cap | test_hardening |
| 13 | Header CRLF blocked | test_http_client |
| 14 | URL CRLF blocked | test_http_client |
| 15 | Write methods blocked | test_http_client |
| 16 | Credentials in URL rejected | test_http_client |
| 17 | Secret masking + HMAC fingerprint | test_secrets |
| 18 | Secret scan dedupe/no leak | test_parsers, test_apk, test_source |
| 19 | Report redaction all formats | test_reporting_privacy, test_report |
| 20 | HTML escaping | test_reporting_privacy |
| 21 | Markdown escaping + atomic write | test_report |
| 22 | CSV formula injection | test_reporting_privacy |
| 23 | Terminal redaction + ANSI strip | test_security_matrix |
| 24 | Checkpoint 0600 + lifecycle | test_security_matrix, test_v89 |
| 25 | Report path traversal sanitized | test_security_matrix |
| 26 | No shell/eval/exec | test_security_matrix |
| 27 | No zip extractall (APK traversal) | test_security_matrix, test_apk |
| 28 | Soft-404 false leak guard | test_v88_fixes |
| 29 | Git leak soft-404 guard | test_advanced |
| 30 | No system file probe | test_hardening |
| 31 | Incomplete scan marked, grade capped | test_report, test_orchestrator |
| 32 | Completeness states | test_orchestrator |
| 33 | Finding dedupe | test_orchestrator, test_parsers |
| 34 | 10-stage coverage all sectors | test_orchestrator |
| 35 | No-evidence finding UNKNOWN/low | test_report |
| 36 | IDOR UNKNOWN without accounts | test_advanced |
| 37 | JWT none-alg detection | test_advanced |
| 38 | CORS credential reflection | test_parsers |
| 39 | Cookie flags | test_parsers |
| 40 | Synthetic secrets only in tests | test_security_matrix |
| 41 | Gate fail-closed all contexts + future sector | test_stage6_invariants |
| 42 | Budget ceiling / invalid env rejected | test_stage6_invariants |
| 43 | Central throttle blocks at budget | test_stage6_invariants |
| 44 | Capture redaction + bounded lines | test_stage6_invariants |
| 45 | Corrupt checkpoint listed, not silent | test_stage6_invariants |
| 46 | Sensitive default HEAD-only | unit + live example.com sector 17 |
| 47 | Raw-socket throttle (port/TLS) | live example.com sector 25 |
