# BugHunter-Pro Roadmap

## Current status: v9.2.1
- 54 scan sectors: 27 Basic (01-30) + 27 Advanced (33-59); full scans: 09 Basic, 60 Advanced, 61 Premium
- Unified platform phases 0-12 complete: web/API/APK/source/SBOM-CVE/network/auth, --level, --diff retest, --doctor
- 188 unit tests passing; roadmap stages 1-7 + Ultimate Final Repair stages 1-12 complete; released as v9.2.0; live retest done (example.com, 73/C, COMPLETE_WITH_BLOCKED_BY_SAFETY, proof PNG 3 pages, no missing sector)
- Every sector live-verified against real targets (example.com, google.com)
- 2026-12-25 Termux re-verification (7 steps): 188 tests OK; scope guard blocks raw/private/localhost/metadata targets incl. tampered resume checkpoint; redaction fixed for truncated PEM header leak (+test); diff no longer marks removed findings FIXED when a check is UNKNOWN (+test); CLI blocked/cancelled exits 2 (was infinite loop), EOF exits 130 without traceback; live example.com sectors 04+12 scan produced client HTML/Bangla learn/proof PNG/diff, reports 0600, no raw secrets. CI 6/6 green at 83ace17 (run 51713445292), 188 tests.
- JSON / Markdown / HTML reports, authorized-target confirmation
- Report manager (10): client/learning report viewer + phone Download export

## Done in v9.0.3 (hardening)
- [x] No production LFI system-file probes; file-path params reported as surface only
- [x] Active sectors opt-in only in Full Scan (BH_ACTIVE=1), BLOCKED BY SAFETY otherwise; port scan excluded by default
- [x] Full Scan in 4 parts, checkpoint/resume, one combined report
- [x] Streaming gzip caps, external lookups default OFF, Markdown escape, atomic writes
- [x] Live Full Scan verified (example.com 70/C, one combined report, Part 4/4 blocked at end)
- [x] crt.sh 502/timeout clean fallback, DKIM duplicate lines deduped

## Done in the accuracy audit
- [x] Fixed DNSSEC (02) and Subdomain (03) checks
- [x] Real Broken Access (07), API (08), Database Exposure (06) checks
- [x] Replaced duplicate sectors with Host Header Injection (19), Cache Security (20), HTTPS Redirect (22)
- [x] Fixed cookie parsing (14), Full Scan includes API sector
- [x] Soft-404 baseline detection helper + warning in sectors 06/07/08

## Accuracy roadmap (goal: as close to perfect as possible)
No scanner can guarantee 100% perfect results: servers can lie,
WAFs can block, networks can fail. This roadmap reduces false
positives/negatives step by step.

- [x] Phase 1: Soft-404 baseline filtering in 06/07/08 (17 already had baseline), verified on angular.dev
- [x] Phase 2: Retry with backoff + 429 handling via req_get in 06/07/08
- [x] Phase 3: Rate-limit (429) detection + WAF/CDN fingerprint (sector 01)
- [x] Phase 4: Confidence on every finding (high/medium/low, auto + explicit, shown in all reports)
- [x] Phase 5: Second-source verification (crt.sh + certspotter + DNS resolve, sector 03)
- [x] Phase 6: Response similarity (normalized difflib ratio) instead of body-length compare

## Future sectors (ideas)
- [x] Port scan sector 25 (21 common ports, threaded)
- [x] JS secret scanner sector 26 (external + inline JS)
- [x] WordPress / CMS detection (sector 30)
- [x] Subdomain takeover check
- [x] Deep probe sector 29 (XSS/SQLi/SSTI/LFI/DOM, read-only)
- [x] CMS detection sector 30
- [x] Dual reports: English client HTML + Bangla-mix learning MD
- [x] Risk score + grade (A-F) in all reports
- [x] Duplicate findings removed automatically
- [x] Full Scan combined report: one English client HTML + one Bangla-mix learning MD (verified 2026-12-18 example.com, score 73/C, majher 131 sector file auto-mucha, shudhu combined 5 file thake)
- [x] Finding spam caps (robots/open-redirect) and capped risk score
- [x] Open redirect: check Location host, not substring (Wikipedia false positive fixed)

## Done in v8.1
- [x] All 27 sectors verified on example.com (2026-12-18)
- [x] Full Scan cleanup: intermediate sector files auto-deleted

## Done in v8.0 (report manager)
- [x] Report menu (10): Client Report (HTML) + Learning Report (MD) sub-menus
- [x] See: client report opens in browser, learning report prints in terminal
- [x] Download: copy to phone Download folder with clean name (Client_Report_<date>.html)
- [x] Latest report picked by modification time, not filename
- [x] Old downloaded reports auto-removed on new download (only latest stays)
- [x] Cleanup option: delete old reports, keep only the latest scan (with confirmation)
- [x] Report menu shows total scans / files stored
- [x] Graceful exit on EOF / Ctrl+C in menus (no traceback)
- [x] CSP/HSTS deep check (unsafe-inline/eval, wildcard, frame-ancestors)
- [x] TLS deep check (old version probe, hostname, self-signed, weak cipher)
- [x] CORS origin reflection variants (null/subdomain/prefix/http)
- [x] Cookie prefix/domain/expiry checks
- [x] DKIM selectors + CAA + MTA-STS
- [x] TRACE reflection + ACAM + expanded sensitive files

## Phase 7
- [x] JS secrets: entropy + provider patterns (AWS/GitHub/Stripe/Slack)
- [x] Subdomain takeover: more fingerprints + CNAME chain
- [x] Directory fuzz: wordlist + extension variants
- [x] GraphQL introspection check
- [x] JWT check: alg none, weak secret, expiry
- [x] Rate-limit / 429 handling in full scan

## Phase 8 (done in v8.6)
- [x] Live full-scan regression on example.com after every phase
- [x] False-positive review pass on all 27 sectors
- [x] Report diff: compare two scans of same target
- [x] Subdomain brute-force with small wordlist (scope-guarded)
- [x] Screenshot capture for client report

## Done in v8.6
- [x] WAF/CDN fingerprint, report diff (--diff), scope-guarded subdomain brute-force with wildcard detection
- [x] Screenshot capture (--screenshot, needs Chromium installed)
- [x] Host-header false positive fixed; TLS version negotiation verified

## Done in v8.7
- [x] Canonical apex/www host detection before scanning
- [x] All target requests routed through SafeClient (redirect scope guard, allow_redirects honoured)
- [x] JS secret scanner limited to target host/twin scripts
- [x] Client report: executive summary, scope/method, limitations, incomplete-check warning
- [x] CSP report-only finding, aggregated robots disallow finding, honest broken-access redirect labels
- [x] Checks Performed registry with PASS/FAIL/UNKNOWN; UNKNOWN status for evidence-less findings
- [x] Confidence-weighted risk score, provisional cap on incomplete checks
- [x] 59 unit tests passing; sectors 04/07/13/26 live-verified on google.com

## Done in v8.8
- [x] DNS rebinding / pinned-IP connections (validated IP only, SNI + Host preserved, lookalike host blocked)
- [x] Report trash + recovery (3-day auto-delete, Report menu 4/5, live-verified: 114 files deleted and recovered)
- [x] Full Scan resume from checkpoint (live-verified)
- [x] Auto scan diff after Full Scan (*_diff.txt, live-verified on example.com)
- [x] Standalone HTML report in combined output
- [x] 65 unit tests passing

## Phase 9 / v8.9 (done in v8.9)
### 1. Per-sector mode: Report only / Report + Solution
- [x] Sector বাছার পর submenu: 1 = শুধু পরীক্ষা + report, 2 = পরীক্ষা + report + সমস্যার সমাধান report
- [x] Mode 1: client report (English) তৈরি হবে, learn report হবে না
- [x] Mode 2: client report + learn report (Bangla mix, attacker কিভাবে ব্যবহার করে + fix)
- [x] Full Scan-এও একই mode বাছাই, CLI flag: --mode report|solution
- [x] সব 27 sector-এ একই আচরণ, কোনো sector বাদ না

### 2. Resume sector (31)
- [x] নতুন menu 31: Resume, থেমে যাওয়া কাজ যেখান থেকে থেমেছে সেখান থেকে শুরু
- [x] Full Scan resume (আছে) + প্রত্যেক single sector-এর জন্যও checkpoint
- [x] Sector চলার সময় checkpoint file: target, sector, mode, শুরু সময়, কতদূর এগিয়েছে
- [x] শেষ হলে checkpoint নিজে মুছে যাবে, মাঝপথে থামলে থেকে যাবে
- [x] একাধিক অসম্পূর্ণ কাজ থাকলে তালিকা দেখিয়ে বাছতে দেবে

### 3. Incomplete scan indicator
- [x] অসম্পূর্ণ কাজ থাকলে main menu-তেই সতর্ক লাইন: কোন target, কোন sector, কখন থেমেছে
- [x] Report menu-তেও একই নির্দশন
- [x] অসম্পূর্ণ report-কে complete বলে চালানো যাবে না, report-এ INCOMPLETE লেখা থাকবে
- [x] Resume করবে নাকি বাতিল করবে, বাছাই দেওয়া হবে

### 4. Performance / Health (32)
- [x] নতুন menu 32: Performance, tool কতটা ভালো চলছে তার হিসাব
- [x] প্রতি sector-এ কত সময় লাগল, গড় সময়, সবচেয়ে ধীর sector কোনটা
- [x] Request সংখ্যা, error/timeout/429 কতবার, success rate
- [x] আগের scan-এর সাথে তুলনা: performance কমেছে কিনা, কমলে কোন sector-এ
- [x] Performance history file, যাতে সময়ের সাথে বদল বোঝা যায়
- [x] Live test + unit test + docs + version bump v8.9
- [x] Note: single-sector resume re-runs that sector; Full Scan resumes from the next unfinished sector
- [x] 69 unit tests passing; mode/resume/performance live-verified on example.com
- [x] v8.9.1: back on every sector, short mode labels, reports/client + reports/my separation

## Unified Platform Plan (approved)
Goal: one shared security engine for web, API, APK, source code, dependencies, authorized infra. Termux non-root first, then Windows/Linux/macOS/server. Developer controls version numbers.
Every finding must have: what the problem is, evidence, safe remediation + retest steps. Severity and confidence separate. Confirmed vs suspected vs informational separate. Zero findings is not zero risk.

- [x] Phase 0: Repository audit and baseline (69 tests passing, clean tree)
- [x] Partial: scope guard, safe HTTP client, TLS, reports (HTML/JSON/MD), resume, performance, client/my separation
- [x] Phase 1: Core hardening: every socket/request through shared client, no os.system, DNS rebinding + redirect + SSRF tests, rate limit (0.2s/host in SafeClient) + request budget (BUGHUNTER_BUDGET, default 3000), CGNAT/mapped-IP blocked, HTTPS-downgrade redirect blocked, 77 tests, sector 12/22 live-verified
- [x] Phase 2: Unified finding model: ID, severity, confidence, evidence (redacted), lifecycle New/Triaged/Confirmed/Fix proposed/Fixed/Retest pending/Resolved/Accepted risk/False positive, retest comparison (stable_key diff), confirmed/suspected/informational classification, 80 tests
- [x] Phase 3: Recon/asset intelligence: DNS records A/AAAA/CNAME/MX/NS/TXT/CAA/SRV, ASN, CT, asset inventory (reports/assets_<domain>.json) + history compare in sector 03, ASN via Team Cymru DoH, 83 tests, live-verified example.com
- [x] Phase 4: Web/API: OpenAPI/Swagger parser, endpoint inventory, GraphQL review, auth/session config review (OIDC), sector 08, 87 tests, live-verified petstore.swagger.io 20 endpoints
- [x] Phase 5: APK static analysis: manifest, permissions, exported components, debuggable, backup, cleartext, deep links, secret indicators (redacted), --apk CLI, pure-python AXML parser, 90 tests
- [x] Phase 6: Source code + dependencies (--source DIR [--cve]): secret/injection/crypto indicators, CycloneDX SBOM, OSV CVE matching deduped by CVE alias with real severity, test-fixture downgrade, SafeClient write-method lock (GET/HEAD/OPTIONS only), 93 tests
- [x] Phase 7: Network/cloud (--net): authorized 21-port sequential connect-only inventory, TLS versions, cloud CNAME + dangling takeover risk from DNS only, no cloud credentials
- [x] Phase 8: Auth/business logic: --authcheck automatic unauthenticated-access (GET only, soft-404 safe), --idor A-vs-B own test accounts (GET only, env cookies), --authplan guided manual checks with PASS/FAIL/UNKNOWN, 100 tests
- [x] Phase 9: Evidence/risk engine: coverage (checks PASS/FAIL/UNKNOWN/ERROR, confirmed/suspected/info), UNKNOWN honesty, scoring methodology in JSON/MD/client HTML, provisional grade cap
- [x] Phase 10: --level beginner/advanced/professional (explanation only, same safety rules), level in report JSON
- [x] Phase 11: Retesting via --diff (FIXED/NEW/STILL OPEN + verdict), monitoring opt-in via user's own cron only, no hidden background scans
- [x] Phase 12: --doctor platform/deps/unsupported check, macOS opener, per-platform install docs; honest: Windows/macOS portable but unverified

## Done in v9.0.1 (safety + hardening audits)
- [x] OPTIONS + screenshot through scope guard / IP pinning; TRACE no longer attempted
- [x] Third-party data notice + BH_NO_EXTERNAL=1 blocks crt.sh/DNS/OSV lookups
- [x] 0.2s delay between target requests; owner-only report folders
- [x] Report/SBOM filename sanitized: crafted APK package name cannot write outside reports/
- [x] Total response deadline: slow-drip servers cannot hang a scan
- [x] Markdown report injection blocked (newlines stripped from title/evidence/checks)
- [x] Download cleanup only deletes exact Client/Learn_Report_<timestamp> files
- [x] Resume re-confirms authorization with target shown
- [x] Cookie/Authorization stripped when redirect changes host; OSV ID URL-quoted
- [x] Invalid BUGHUNTER_BUDGET falls back to 3000; requirements pinned (requests, dnspython)
- [x] 107 unit tests passing

## Phase 13: Advanced sectors 33-59 (DONE, safety-first, NOT in Full Scan)
Rule for all: authorized target only, SafeClient only, read-only by default.
No brute-force, no default-credential login attempts, no OTP guessing,
no race/double-spend bursts, no smuggling/deserialization exploit payloads.
Auth checks use only the operator's own test accounts/session (env vars).
Each sector: PASS/FAIL/UNKNOWN + confidence + evidence (redacted) + fix + retest.

### Batch A: reuse existing engines, new menu entries
- [x] 33 SQL Injection: sector 29 engine, error/boolean differential, read-only
- [x] 34 XSS Reflected/Stored/DOM: sector 29 + DOM sink scan; stored = guided (no posting)
- [x] 40 JWT/OAuth: existing JWT check + OAuth config review (redirect_uri, PKCE, state)
- [x] 42 Rate Limiting: existing 429/Retry-After evidence + header review, no flooding
- [x] 44 Command Injection/SSTI: sector 29 SSTI + timing-free command indicators
- [x] 46 Path Traversal/LFI/RFI: sector 29 LFI, traversal read-only, RFI = config/guided
- [x] 47 Clickjacking: X-Frame-Options + CSP frame-ancestors verdict
- [x] 50 GraphQL: existing introspection + depth/alias/batch config review
- [x] 52 Known CVE/Outdated Library: SBOM/OSV engine + JS library version fingerprint
- [x] 53 WAF Detection: existing fingerprint sector, standalone menu entry
- [x] 54 Error/Info Disclosure: stack trace, version, debug page indicators
- [x] 56 Git/Backup/Config Leak: .git/.env/.bak existing sensitive-file engine

### Batch B: new safe heuristic sectors
- [x] 35 CSRF: token presence, SameSite, Origin/Referer policy review (no state change)
- [x] 36 SSRF: URL-parameter inventory + allowlist/redirect behaviour, no internal probing
- [x] 37 IDOR/BOLA: own A/B accounts, ID +-1/+-2 on own objects, 200+other-data = flag
- [x] 39 Session: cookie flags, expiry, fixation (own session), logout invalidation (own)
- [x] 41 Password Reset/2FA: token entropy/expiry/single-use review, OTP rate-limit headers; no guessing
- [x] 43 File Upload: form/accept/extension policy review; upload test only guided, harmless file
- [x] 45 XXE: XML endpoint inventory + parser config indicators, no entity payload to internal files
- [x] 48 CRLF/Header Injection: reflected header value check with harmless marker
- [x] 49 Mass Assignment: own-account profile field inventory, guided (no privilege change)
- [x] 51 WebSocket: ws/wss endpoint inventory, origin check + auth-on-connect review
- [x] 57 Parameter Discovery: wordlist on own target, soft-404 filtered, budget-capped
- [x] 58 Cache Poisoning/Smuggling: cache header review only; smuggling = guided, no payloads
- [x] 59 Insecure Deserialization: serialized-data indicators (cookies/params), guided

### Batch C: protection checks, never attacks
- [x] 38 Authentication: login page hardening, lockout/rate-limit/CAPTCHA presence,
      password policy text, default-cred = documentation warning only (no login attempts)
- [x] 55 Business Logic: negative/decimal quantity + price-field review on own cart,
      race condition = guided manual checklist (no parallel burst)

### Per batch
- [x] Menu wiring 33-59 + Full Scan inclusion decision per sector
- [x] Unit tests with fixture responses for every new parser/verdict
- [x] Live verify on example.com (and own test target for auth sectors)
- [x] README + ROADMAP + PROJECT_NOTES update, version unchanged until developer says
- [x] 60 Advanced Full Scan: sectors 33-59 only, one combined report (27 sector rows verified)
- [x] 61 Premium Full Scan: Basic 27 + Advanced 27 = 54 sectors, one combined client HTML (verified example.com)
- [x] Combined report merges every sector's checks + findings into one file; sector verdict UNKNOWN if inner checks UNKNOWN
- [x] Separate checkpoints per full-scan kind (basic/advanced/premium)

## Done: Terminal proof images
- [x] Real terminal output captured per run, rendered as 100% English PNG proof (core/capture.py + core/proof.py)
- [x] Gallery export: cp to /sdcard/Pictures/BugHunter-Pro/ + termux-media-scan

## Final test (sorbosheshe, sob kaj shesh hole)
- [x] FINAL TEST: Full scan chaliye proof PNG koy page hoy check kora

## Phase 14 (done)
- [x] PDF client report (pure-python, Termux-friendly)
- [x] Findings CSV export (Excel-friendly, retest tracking)
- [x] Saved profiles + multi-target queue (scope-guarded, each target authorized)
- [x] Report integrity: SHA-256 hash printed in report + proof image
- [x] Proof PNG auto-export to gallery after scan (opt-in)

- [x] Client reports auto-download to Download/BugHunter-Pro with clear names (BH_REPORT_DOWNLOAD=0 to disable)
- [x] Report See fix: client HTML opens via local server 127.0.0.1:8765 (browser cannot read content:// Termux paths); auto-download now includes the client HTML (was missing, only PDF/CSV/JSON/hash went)

## Done in v9.0.2 (client-protection audit)
- [x] Custom request interval: prompt (Enter = 1s), --interval/--delay, port checks included, sector timeout scales
- [x] Scope lock, circuit breaker, crawler denylist, cache-buster cache checks
- [x] 1-4KB-capped reads, no content in reports, cookie/OAuth redaction, external JS skipped, IDOR id validation, authcheck soft-404 guard, takeover DNS-only
- [x] Docs synced, 129 unit tests, live interval timing verified

## Master Hardening Program (owner decision: security gate > new features)
Priority: Security Gate, Client Safety, Secret Protection, Resource Control, Test Coverage. No version/commit/push without owner approval. Professional mode never disables core safety.
- [x] Phase 0: Read-only audit (all sectors, network/subprocess/file/secret paths), P0-P3 report, owner approval
- [x] Phase 1: Critical client safety (sector classification registry, active authorization central, no secret-file content retrieval)
- [x] Phase 2: Core tool security (SSRF/scope/DNS pinning, decompression, budgets, redirects, file access, redaction)
- [x] Phase 3: Secret Exposure Engine (masked evidence, local HMAC fingerprint, CONFIRMED/POTENTIAL/INCONCLUSIVE/NOT_TESTED/BLOCKED_BY_SAFETY, leakage tests)
- [x] Phase 4: Unified Full Scan orchestrator (10 stages, dedupe, failure isolation, completeness states)
- [x] Phase 5: Reporting + privacy (MD/HTML/JSON/terminal/CSV sanitization, checkpoint/log secret safety, external provider consent)
- [x] Phase 6: Testing (40 security regression areas, synthetic secrets only, executed results)
- [x] Phase 7: Documentation sync (README/ROADMAP/security policy/install)
- [x] Phase 8: Release readiness report (NOT READY if any acceptance criterion fails)
Acceptance: no unclassified sector runs; no unauthorized active test; no complete secret-file retrieval by default; no raw secrets in reports/logs/checkpoints; all network controlled; redirects revalidated; budgets enforced; incomplete scans marked.
Profiles: A Beginner Safe (passive), B Advanced (selected controlled), C Professional (full, audit trail) - same core safety.
Already done in v9.0.3: LFI probe removed, active opt-in BH_ACTIVE, external default OFF, gzip streaming cap, MD escape, atomic writes, Full Scan 4 parts one report, 133 tests.

## Master Prompt: Security Hardening & Capability Preservation (v9.1.0)
### Stage 1: Inventory & Baseline
- [x] Feature inventory + before/after preservation matrix (FEATURE_MATRIX.md)
- [x] Baseline test result recorded (162 tests OK)
### Stage 2: Central Authorization & Active Gate
- [x] Classifications: PASSIVE/CONTROLLED_ACTIVE/SENSITIVE_DATA_INSPECTION/INFRASTRUCTURE_TEST/MANUAL_ONLY/DISABLED
- [x] Separate opt-in: active, sensitive-inspection, infrastructure
- [x] Gate enforced: Full/Advanced/Beginner/Single/CLI/--yes/Resume/Direct/Orchestrator, fail-closed unknown
### Stage 3: Sensitive File Inspection
- [x] Default: metadata-only, no body download (sector 06/17/23 + all)
- [x] Explicit mode: streaming hard byte cap, Range-ignoring safe, no unsafe redirect, no raw disk/log/report
### Stage 4: Unified Secret Detection & Masking
- [x] core.secrets + secret_scan unified, all categories, masked evidence only
- [x] HMAC fingerprint: random local key, 0600, never exported/printed, no predictable fallback
- [x] Finding: category/location/confidence/severity/rotation+retest guidance
### Stage 5: HTTP/Scope/Budget/Rate
- [x] DNS rebinding protection, IP pinning, redirect revalidation, scope lock all paths
- [x] Hard request budget ceiling (env can only lower), invalid env rejected
- [x] Central rate limiter, no bypass; raw socket under central policy; Host-header scope-bound
- [x] Streaming + decompression limits, timeouts, circuit breaker, incomplete reporting
### Stage 6: Capture/Report/Checkpoint
- [x] Central redaction before capture, bounded buffers, report escaping
- [x] Atomic checkpoint, 0600, corruption detection, no silent overwrite, safe resume
- [x] No HMAC key/raw body/secret in export, filename, metadata, proof
### Stage 7: Tests
- [x] Gate bypass tests all entry points + future-sector invariant
- [x] Sensitive: no default body, Range-ignore, compressed oversize, no leak in report/exception/capture
- [x] Scope: redirect/rebinding/private IP/subdomain/shared infra/Host-header/IPv4+IPv6
- [x] Budget/rate/retry/circuit/raw-socket/interrupted; full regression
### Stage 8: Docs & Release Accuracy
- [x] README/ROADMAP/SECURITY/SECURITY_TEST_MATRIX/RELEASE_READINESS/PROJECT_NOTES match code
- [x] Implemented/Tested/Partial/Not tested/Manual distinguished; no READY claim on unit tests alone
- [x] Cross-platform limits documented (Termux/Linux/Windows/macOS/headless)
### Acceptance
- [x] All sectors accounted, no capability loss, version unchanged without approval
- [x] No commit/push without owner approval

## FINAL SECURITY GAP CLOSURE (post v9.1.0, version unchanged)
Principle: fix security weaknesses without reducing detection capability. No sector/feature/CLI removal, no commit/push without owner approval.
- [x] Stage 1 Baseline inventory and tests (commit, sectors, CLI, orchestrator, tests, preservation checklist)
- [x] Stage 2 Individual Active Gate: CONTROLLED_ACTIVE requires explicit BH_ACTIVE in every path (full/advanced/beginner/single/CLI/resume/orchestrator); --yes and sector selection are not authorization; SENSITIVE/INFRA separate; MANUAL_ONLY/DISABLED never run; malformed permission fails closed; centralized policy, clear denial message
- [x] Stage 3 --net infra authorization: BH_INFRA independent of BH_ACTIVE/--yes, exact IP/CIDR scope validated against resolved IP, CDN/shared IP not auto-authorized, budget+rate limit, decision recorded, resume revalidates
- [x] Stage 4 Unified secret detection: one pipeline (secrets/parsers/17/06/23/JS scanner), category-specific masked evidence [REDACTED: TYPE], no prefix/suffix, short secrets fully masked, random 0600 HMAC key never exported/printed, private-key header only, evidence: category/location/mask/confidence/severity/method/remediation/rotation/retest
- [x] Stage 5 Capture buffer: bounded hard-limited, incremental flush, overflow reported not silent, structured findings preserved separately, concurrency-safe, redaction before storage
- [x] Stage 6 Sensitive inspection validation: metadata-only default, BH_SENSITIVE bounded streaming even if Range ignored, compression limits, no raw disk/log, blocked/incomplete never reported clean
- [x] Stage 7 HTTP/scope/resource validation: DNS rebinding/IP pinning/redirect revalidation, per-host rate limit, budget ceiling, timeouts, bounded streaming, circuit breaker, safe retry, graceful interrupt; zero-impact not guaranteed (documented)
- [x] Stage 8 Checkpoint/report/export validation: atomic, 0600, no silent overwrite, resume target+authorization revalidation, redaction, escaping, no HMAC/raw export, incomplete indicators
- [x] Stage 9 Full regression: new tests per gap (active gate all paths+future invariant, --net scope, secret categories/masking/HMAC, capture overflow/concurrency, sensitive oversized/compressed), all old tests, feature inventory diff
- [x] Stage 10 Docs sync + release readiness: actual test counts only, no all-read-only claim, unverified platforms/features listed, READY not on unit tests alone
Acceptance: all 54 sectors preserved, gates consistent, --net infra-scoped, unified secrets, bounded capture, budget/rate central, resume cannot bypass, docs match behavior, no unapproved commit/push.

Final gap closure executed: 178 tests OK (172 baseline + 6 new in tests/test_final_gap.py); single-sector active blocked without BH_ACTIVE (verified CLI), --net blocked without BH_INFRA+BH_INFRA_SCOPE (verified CLI); committed and pushed b82c3cf. Zero-impact scanning cannot be guaranteed.

## ULTIMATE FINAL REPAIR & RELEASE LOCK (post b82c3cf, version unchanged)
- [x] Stage 1-2 Baseline + preservation matrix (FEATURE_MATRIX.md)
- [x] Stage 3 Unified authorization verify (all contexts, execution-blocking test)
- [x] Stage 4 Infra authorization verify (--net/sector25 scope, socket throttle)
- [x] Stage 5 Unified secrets in sector 06/23 (17/JS/source/APK already)
- [x] Stage 6 Sensitive inspection verify (default metadata, bounded explicit)
- [x] Stage 7 Capture stress test (concurrent, overflow, findings preserved)
- [x] Stage 8 HTTP/scope/resource verify
- [x] Stage 9 Report/checkpoint/resume verify
- [x] Stage 10 Full regression, actual counts
- [x] Stage 11 Docs sync; Stage 12 CI matrix 6/6 green (Ubuntu/Windows/macOS x 3.11/3.12), production ready
- [x] Stage 12 FINAL_SECURITY_CLOSURE_REPORT.md + release recommendation
- [x] CI runner fix: macos-latest (arm64) capacity-blocked, switched to macos-15-intel; 6/6 green re-verified at 01b794d, run 51705070882, 186 tests
No commit/push without owner approval.
