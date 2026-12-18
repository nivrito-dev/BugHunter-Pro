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
- Redirects to subdomains (including www) are blocked; authorize the
  exact host you intend to scan.
