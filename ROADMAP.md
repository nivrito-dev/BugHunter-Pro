# BugHunter-Pro Roadmap

## Current status: v8.8
- 31 menu items: 27 scan sectors (01-08, 12-30) + Full Scan (09) + Report (10) + About (11)
- Every sector live-verified against real targets (example.com, google.com)
- JSON / Markdown / HTML reports, authorized-target confirmation
- Report manager (10): client/learning report viewer + phone Download export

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
