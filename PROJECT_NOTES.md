# BugHunter-Pro Notes
- User instruction: fast + accurate, very careful, no mistakes
- Every change: backup first, exact-match patch (assert), syntax check, live test
- Scope Guard done: core/scope_guard.py + tests/test_scope_guard.py (passing)
- WARNING: two final.py copies: ~/final.py (118 lines, patched) vs ~/BugHunter-Pro/final.py (8219B, unpatched)
- Always work inside ~/BugHunter-Pro
- Phase 1 COMPLETE: Scope Guard integrated into ~/BugHunter-Pro/final.py (menu domain input, line ~189)
- Live test passed: 127.0.0.1 BLOCKED, auth 'n' Cancelled, example.com Scope OK + scan, EXIT 0
- Backup: final.py.bak1 | Next: Phase 2
- Phase 2 START: Safe HTTP Client (redirect scope check, rate limit, timeout)
- LESSON: never patch partial import line; always replace whole line + verify diff
- Phase 2 COMPLETE: SafeClient in core/http_client.py, integrated 3 target requests in final.py
- Redirect out-of-scope blocked, rate limit 0.5s, timeout 10s, backup final.py.bak2
- Live test: option 5 example.com -> 200 Cloudflare, EXIT 0
- Next: Phase 3 Findings + Report (JSON/Markdown)
- Phase 3 START: Findings + Report (JSON/Markdown)
- Phase 3 COMPLETE: core/report.py integrated into s4 headers in BugHunter-Pro/final.py
- Live: example.com medium=5, JSON+MD in reports/
- NOTE: always run from ~/BugHunter-Pro (core/ is there)
- Phase 4 COMPLETE: SafeClient.get/head in s4,s5,s6,s7 (only crt.sh uses requests)
- s6 sensitive file 200 -> high finding; [10] shows latest reports/*.md
- Live: options 4,6,7,10 EXIT 0, 7 tests OK
- Phase 5 COMPLETE: [09] Full Scan runs s1-s7, report names use microseconds
- Live full scan example.com EXIT 0, 2 reports (headers + database), 7 tests OK

## Known Limitation (v8.2 fixes)
- DNS rebinding: scope check resolves DNS, then requests resolves again.
  IP pinning is not implemented yet, so a fast-changing DNS answer could
  differ between check and connection. Treat as PARTIALLY SUPPORTED.
- Redirects outside the target host and its apex/www twin are blocked.
  The canonical twin (apex <-> www) is followed once before scanning.

## Current status (v8.9.1)
- Roadmap complete: no open items in ROADMAP.md
- Checks Performed registry: PASS/FAIL/UNKNOWN per sector in combined reports
- Evidence-less findings: UNKNOWN status, low confidence
- Risk score: confidence-weighted, capped below A when checks are UNKNOWN
- CLI: --sectors 04,13 for subset combined scan, --yes skips authorization prompt (use only for authorized targets)
- 59 unit tests passing; live-verified on example.com and google.com

## Current status (v9.0.1)
- Safety audit: OPTIONS/screenshot scope-pinned, no TRACE, BH_NO_EXTERNAL=1, 0.2s target delay, owner-only report folders
- Hardening audit: filename sanitize (APK path traversal), response total deadline (slow-drip), MD injection blocked, download cleanup exact-pattern only, resume re-confirm, cookie strip on host-change redirect, OSV quote, budget fallback, deps pinned
- 107 unit tests passing; version stays v9.0.1 per developer decision
- Phase 13 done: advanced sectors 33-59 in core/advanced.py, separate from Full Scan, same rules (authorized, SafeClient read-only, mode 1/2, resume/performance). 121 tests, live-verified 33/47/53/56/59 on example.com. Version unchanged v9.0.1
- 60 Advanced Full Scan + 61 Premium Full Scan added; each = one combined client HTML, all sector checks/findings merged, intermediate files deleted. Premium verified 54 sector rows. NOTE: port scan false positives on Cloudflare IP (Telnet/MySQL/Redis) - fix later
- Report fix: menu 10 See opens client HTML via local http.server 127.0.0.1:8765 + termux-open-url (content:// and file:// fail in browser). Needs procps (pkill) + termux-api, both in install.sh/README package list.
- Auto-download fix: core/report.py wrap now passes client HTML path to export_client_reports; scan end downloads HTML+PDF+CSV+JSON+hash to Download/BugHunter-Pro, learning report excluded. Live-verified.

## Current status (v9.0.3)
- Client-protection audit done, detection unchanged
- Interval: prompt (Enter=1s) or --interval/--delay N (0-60s); actual gap = interval + response, never faster. Premium 1s: 10-18 min, 5s: 42-60 min
- Scope lock (BH_TARGET), circuit breaker 8x429/5xx -> 60s, sector timeout max(240, interval*90)
- 129 unit tests; v9.0.1 -> v9.0.2

- Hardening v9.0.3: LFI probe removed, active opt-in BH_ACTIVE=1, external default OFF BH_EXTERNAL=1, gzip streaming cap, MD escape + atomic write, Full Scan 4 parts one report, 133 tests OK, live Full Scan verified example.com 70/C. External lookup prompt: client site hole Enter (na), y only with client permission.
- Master Hardening Program noted in ROADMAP: Phase 0 audit first, owner approval before edits, security gate/client safety/secret protection/resource control/test coverage over new features.

## Current status (v9.1.0)
- 54 sectors (27 Basic + 27 Advanced), full scans 09/60/61, unified 10-stage orchestration, paginated proof PNG, scan diff, asset inventory
- Stage header fix (skip notice, no duplicate Stage 9); TLS 1.0/1.1 findings verified present (BH-004/005 on example.com)
- At v9.1.0 release: 158 unit tests, live test example.com 70/C, proof 4 pages (superseded by roadmap section below: 172 tests, 73/C)

## Roadmap stages 1-7 (post v9.1.0, version unchanged)
- Sensitive sectors default HEAD/metadata-only; BH_SENSITIVE=1 bounded 4KB check, fingerprint evidence
- Budget hard ceiling 3000 (env only lowers, invalid rejected); central throttle for HTTP+raw sockets
- Capture/proof redaction + bounds; atomic 0600 reports/checkpoints; corrupt checkpoint preserved
- 172 tests OK (test_stage6_invariants added). Live retest done: 17 default/explicit clean, 25 CDN guard, full scan 73/C COMPLETE_WITH_BLOCKED_BY_SAFETY; owner approval pending for commit
