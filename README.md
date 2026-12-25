![Banner](banner.jpg)

# BugHunter-Pro v9.2.1

Advanced bug bounty reconnaissance tool. Tested on Termux (Android, non-root) and CI-verified on Linux/Windows/macOS (Python 3.11/3.12, 188 tests).

54 scan sectors (27 Basic + 27 Advanced; passive by default, controlled-active/sensitive/infrastructure sectors need explicit BH_ACTIVE/BH_SENSITIVE/BH_INFRA authorization in every mode including single-sector and --net with BH_INFRA_SCOPE), scope-guarded requests, evidence-backed findings with PASS/FAIL/UNKNOWN check status, and a polished English client report plus a Bangla learning report. 188 unit tests.

![Screenshot](screenshot-v9.2.0.jpg)


## Setup (Termux)
1. Install Termux from F-Droid (not Play Store).
2. Run: `pkg install -y git && git clone <repo-url> && cd BugHunter-Pro && bash install.sh`
3. Allow storage permission when asked.
4. Recommended: install the **Termux:API** app from F-Droid (same source as Termux): https://f-droid.org/packages/com.termux.api/
   Open it once, tap **DISABLE BATTERY OPTIMIZATIONS**, allow.
   This lets proof images appear in your Gallery instantly. Without it everything still works, images are saved in `reports/client/` and `Pictures/BugHunter-Pro/`, Gallery may just show them later.

## Safety (client protection)
- Read-only only: GET/HEAD/OPTIONS to targets, write methods blocked in SafeClient
- Client request interval: menu asks seconds between requests (Enter = 1s), or --interval 5 / --delay 5; never faster than instructed (0.2s floor), port checks follow it
- Scope lock: no request leaves the authorized target; circuit breaker pauses 60s after 8 straight 429/5xx
- Crawler never touches cart/checkout/pay/follow/like/cancel/confirm/token links; cache checks use a cache-buster; sensitive/backup files read only first 1-4KB (Range, hard-capped), content never in reports; session cookies/OAuth codes redacted
- Request budget, scope guard, IP pinning, no private IPs
- Port check: 21 ports, sequential, connect only, no banner grabbing
- Source/APK scans are local files only; CVE lookup goes to OSV.dev, never to client

## Features
- CLI: --source DIR [--cve] source + dependency SBOM + CVE scan
- CLI: --apk FILE.apk static APK analysis
- [60] Advanced Full Scan (33-59), [61] Premium Full Scan (54 sectors), one combined client report each
- CLI: --interval N (alias --delay N) client-instructed seconds between requests
- [01] Network & IP + WAF/CDN fingerprint
- [02] DNSSEC Check
- [03] Subdomain Finder (crt.sh + certspotter + scope-guarded brute-force, wildcard-safe)
- [04] Security Headers Checker
- [05] Server Sector
- [06] Database Sector - sensitive files check
- [07] Broken Sector
- [08] App / API Sector - GraphQL introspection, JWT alg/expiry, API discovery
- [09] Basic Full Scan - all basic sectors together
- [10] Reports - client HTML + learning MD viewer, Download export
- [12] SSL Checker - protocol, issuer, expiry
- [13] Robots/Sitemap - robots.txt, sitemap.xml, security.txt
- [14] Cookie Checker - Secure, HttpOnly, SameSite flags
- [15] CORS Checker - origin reflection, wildcard + credentials
- [16] HTTP Methods - TRACE, PUT, DELETE detection
- [17] Sensitive Files - .env, .git/config exposure
- [18] Email Security - SPF, DMARC via DNS-over-HTTPS
- [19] Host Header Injection - evil Host reflection
- [20] Cache Security - sensitive response caching
- [21] Open Redirect - common redirect parameters
- [22] HTTPS Redirect - HTTP to HTTPS enforcement
- [23] Directory Listing - directory fuzzing, backup files, autoindex exposure
- [24] Robots Secrets - sensitive Disallow paths
- [25] Port Scan - 21 common ports, risky port alerts
- [26] JS Secret Scanner - API keys/JWT in JS files (masked in reports)
- [27] Subdomain Takeover - dangling CNAME check (crt.sh + fallback list)
- [28] Missing Recovery - retries failed sectors via alternate sources
- [29] Deep Probe - reflected XSS, SQLi, SSTI, LFI, DOM sinks (read-only markers)
- [30] CMS Detection - WordPress/Joomla/Drupal/Shopify/Wix + WP exposure checks
- [31] Resume - interrupted sector/full scan resume or cancel
- [32] Performance - per-sector timing, average, slowest, success rate
- Every sector: mode 1 = report only, mode 2 = report + solution, 0 = Back; reports saved in reports/client/ and reports/my/
- Scope Guard - no requests outside the allowed scope
- SafeClient - safe requests with timeout

## Installation (Termux - fresh setup)

New Termux? Follow the steps. Everything needed for bug
bounty work + this tool gets installed.

Step 1 - Update Termux and allow storage access:

    pkg update && pkg upgrade -y
    termux-setup-storage

Step 2 - Install essential packages:

    pkg install -y git python curl wget openssl dnsutils whois jq nano python-pillow termux-api procps

- git: download/update tools from GitHub
- python: run this tool
- curl / wget: manual HTTP testing
- openssl: SSL/TLS checking by hand
- dnsutils: dig / nslookup for DNS recon
- whois: domain ownership lookup
- jq: read JSON reports nicely
- nano: edit files in Termux
- python-pillow: proof PNG images (Pillow; on Termux use this pkg, not pip)
- termux-api: termux-open-url / termux-media-scan commands (open report in browser, proof images in Gallery); also install the Termux:API app from F-Droid
- procps: pkill, used to restart the local report server when opening a report

Step 3 - Download BugHunter-Pro + Python packages:

    git clone https://github.com/nivrito-dev/BugHunter-Pro.git
    cd BugHunter-Pro
    pip install --upgrade pip
    pip install -r requirements.txt

(requests + dnspython + Pillow - the only Python packages needed; on Termux Pillow comes from python-pillow above)

Step 4 - Run it:

    python3 final.py

Update later anytime:

    cd ~/BugHunter-Pro && git pull

Linux / Kali Linux (Debian-based): sudo apt install -y git python3 python3-pip curl dnsutils whois jq
then Step 3-4 with python3. No root needed to run the tool.

Windows: install Python 3 from python.org (tick "Add python.exe to PATH") and Git from git-scm.com, then in PowerShell:
    git clone https://github.com/nivrito-dev/BugHunter-Pro; cd BugHunter-Pro
    py -m pip install -r requirements.txt
    py final.py

macOS: brew install git python3, then Step 3-4 with python3.

## Tests
    python3 -m unittest discover -s tests
188 tests, synthetic secrets only. Matrix: SECURITY_TEST_MATRIX.md

## Rules
Only use on sites you have permission to test, such as bug bounty programs.

## Privacy / third-party data
Private mode is the default: external lookups (crt.sh, certspotter, dns.google, hackertarget, cloudflare-dns) are OFF unless you answer yes at the scan prompt or set `BH_EXTERNAL=1`, because they share the target domain with those services. The optional `--cve` check sends dependency names/versions to OSV.dev, only with `BH_EXTERNAL=1`. `BH_NO_EXTERNAL=1` forces them off.
Reports are saved under `reports/` with owner-only permissions.

## Author
GitHub: https://github.com/nivrito-dev

## Accuracy
- Subdomains verified via crt.sh + certspotter + DNS resolve
- Soft-404 detection by response similarity, not body length
- Open redirect checks the Location host, not substrings
- Duplicate/spam findings are capped automatically
- GraphQL/JWT findings parsed from real responses, not substring guesses
- Rate-limit (429/503) honours Retry-After, capped at 30s
- 188 unit tests, parsers verified against fixture responses
- Hardened: sanitized report filenames, slow-drip response deadline, no Markdown injection, pinned dependencies
- Three full scans, each one combined client HTML with every sector report merged in one file: 09 Basic (27 sectors), 60 Advanced (33-59 only, 27 sectors), 61 Premium (Basic+Advanced, 54 sectors)
- Advanced sectors 33-59 (also runnable individually): SQLi, XSS, CSRF, SSRF, IDOR/BOLA (own A/B accounts), Auth, Session, JWT/OAuth, Reset/2FA, Rate Limit, Upload, SSTI, XXE, Traversal/LFI, Clickjacking, CRLF, Mass Assignment, GraphQL, WebSocket, CVE/Library, WAF, Info Disclosure, Business Logic, Git/Backup Leak, Param Discovery, Cache Poisoning, Deserialization. Safety-first: no brute-force/OTP guessing/race bursts/smuggling payloads; guided UNKNOWN where a write or attack would be needed
- Report diff: `python3 final.py --diff OLD.json NEW.json`
- Screenshot: `python3 final.py --screenshot DOMAIN` (needs Chromium)
- Selected sectors, combined report: `python3 final.py -d DOMAIN --sectors 04,13 --yes`

## Changelog
### v9.2.1
- Termux re-verification fixes: truncated PEM redaction leak, diff no longer reports FIXED when a check is UNKNOWN (UNVERIFIED), CLI blocked/cancelled target exits 2 instead of infinite loop, EOF exits 130 without traceback
- 188 unit tests; CI 6/6 green on Ubuntu/Windows/macOS x Python 3.11/3.12 (run 51713445292)
### v9.2.0
- Production lock: dual-gate sectors 23/29 (BH_ACTIVE+BH_SENSITIVE) and 56 (BH_SENSITIVE+BH_ACTIVE), checkpoint validation, central allowlisted OSV client
- Cross-platform: explicit UTF-8 encoding, os.devnull, path fixes; CI 6/6 green on Ubuntu/Windows/macOS x Python 3.11/3.12, 186 tests

### Post-v9.1.0 roadmap hardening
- Sensitive-file sectors: HEAD/metadata-only by default; `BH_SENSITIVE=1` enables a bounded body check (4KB hard cap), evidence is mask + HMAC fingerprint only
- Request budget hard ceiling 3000 (`BUGHUNTER_BUDGET` can only lower it, invalid values rejected); HTTP and raw-socket (port/TLS) checks share one central rate limiter
- Terminal capture/proof redacted and bounded; reports/checkpoints written atomically with 0600; corrupt checkpoints preserved and reported, never silently overwritten
- 178 unit tests; live retest on example.com: sector 17 default/explicit clean, sector 25 CDN-intercept guard, Basic Full Scan 73/C COMPLETE_WITH_BLOCKED_BY_SAFETY, no missing sector, proof 3 pages
### v9.1.0
- 54 sectors: 27 Basic (01-30) + 27 Advanced (33-59); three full scans: 09 Basic, 60 Advanced, 61 Premium (all 54), each one combined report
- Unified 10-stage Full Scan with dedupe, completeness state (COMPLETE / COMPLETE_WITH_BLOCKED_BY_SAFETY / INCOMPLETE), scan diff vs previous scan, asset inventory change tracking
- Proof PNG: paginated client proof images (example.com full scan: 4 pages), auto-export to Download/BugHunter-Pro and Gallery
- Stage header fix: stages with no Basic sector are announced as skipped, Stage 9 header no longer printed twice
- 158 unit tests; final live test: example.com Basic Full Scan, score 70/C, no missing sector
### v9.0.3 (hardening)
- Client safety: no production system-file (LFI) probes, sensitive-file reads Range-capped at 1KB (4KB for DB/backup paths in sectors 06/23, hard-capped client-side even if the server ignores Range), active sectors (19 Host Header, 25 Port, 29 Deep Probe, 33 SQLi, 34 XSS, 44 SSTI, 46 LFI, 48 CRLF, 58 Cache Poison) excluded from default Full Scan and marked BLOCKED BY SAFETY unless BH_ACTIVE=1
- Full Scan runs in 4 parts (Passive Recon, Surface Mapping, Safe Assessment, Active Validation opt-in) with checkpoint/resume, still ONE combined report file
- Tool security: streaming gzip decompression with output/ratio caps, external lookups default OFF (private mode, opt-in prompt), Markdown escaping, atomic report writes, Pillow pinned
- 133 unit tests (4 new hardening tests)
- Live-verified Full Scan on example.com (70/C): Part 4/4 BLOCKED BY SAFETY at end, DKIM dedupe, crt.sh 502/timeout handled cleanly
### v9.0.2
- Client-protection audit: every sector checked for side effects, detection unchanged
- Custom request interval: prompt after authorization (Enter = 1s) plus --interval/--delay; sector timeout scales with interval
- Scope lock, circuit breaker, crawler dangerous-link denylist, cache-buster cache checks, 1-4KB-capped sensitive/backup reads, cookie/OAuth redaction, external JS host check, IDOR id validation, authcheck soft-404 guard, takeover DNS-only
- Docs synced (README/ROADMAP/PROJECT_NOTES), 129 unit tests
### v9.0.1
- Safety audit: OPTIONS and screenshot now go through scope/IP pinning, TRACE no longer attempted
- Third-party data notice + BH_NO_EXTERNAL=1 to block crt.sh/DNS/OSV lookups
- 0.2s delay between target requests, owner-only report folders, 129 unit tests
- Hardening: report/SBOM filenames sanitized (crafted APK package name cannot escape reports/), total response deadline stops slow-drip hangs, Markdown report injection via newlines blocked
- Hardening: Download cleanup only removes exact Client/Learn_Report_<timestamp> files, Resume re-confirms authorization, Cookie/Authorization stripped when a redirect changes host, OSV IDs URL-quoted, invalid BUGHUNTER_BUDGET falls back safely, dependencies pinned
### v9.0.0
- Roadmap phases 1-12 complete; sector 09 renamed Basic Full Scan (existing sectors are the Basic set)
- Source/SBOM/CVE (--source, --sbom), network/TLS/cloud-DNS inventory (--net)
- Auth: --authcheck (unauthenticated access), --idor (own A/B test accounts), --authplan guided checks; write methods locked to GET/HEAD/OPTIONS
- Coverage + scoring methodology in reports, --level beginner/advanced/professional
- Retest diff verdict (FIXED/NEW/STILL OPEN), --doctor platform check, 104 unit tests
### v8.9.1
- Back (0) on every sector mode prompt
- Short mode labels: 1 = Shudhu porikkhar report, 2 = Porikkhar report o somadhan
- Reports stored separately: reports/client/ for client report, reports/my/ for owner reports
- Client report is a single self-contained HTML with score, executive summary, scope, limitations, checks, findings and fixes; redundant plain HTML removed

### v8.9
- Per-sector mode: 1 = test + client report only, 2 = test + report + solution (learn) report. CLI: --mode report|solution
- Menu 31 Resume: interrupted sector/full scan is marked incomplete and can be resumed or cancelled
- Incomplete indicator on main menu and Report menu until resumed/cancelled
- Menu 32 Performance: per-sector run time, average, slowest sector, success rate, slower/faster than previous average

### v8.8
- DNS rebinding protection: target requests connect only to the validated IP (pinned IP + SNI/Host preserved), lookalike hosts blocked
- Report trash: delete all reports to trash, recover within 3 days, then auto-delete (Report menu 4/5)
- Full Scan resume: interrupted scan resumes from checkpoint instead of starting over
- Auto scan diff: Full Scan compares with the previous scan and writes a *_diff.txt
- Standalone HTML report saved alongside client HTML / learning MD / JSON

### v8.7
- Canonical host: apex->www (or reverse) redirect is followed once, scan runs on the real host
- Scope-safe requests: every target request goes through SafeClient, redirects cannot leave authorized scope; external JS files are skipped
- Client report: executive summary, scope/method, limitations, incomplete-check warning
- Accuracy: CSP report-only reported separately, robots.txt disallow paths aggregated, broken-access redirects labelled by destination
- Checks Performed table (PASS/FAIL/UNKNOWN per sector); evidence-less findings marked UNKNOWN/low
- Risk score weighted by confidence; incomplete checks cap grade below A (provisional)
- 129 unit tests; live-verified on google.com
### v8.6
- WAF/CDN fingerprint (Cloudflare/Akamai/AWS/Imperva/Sucuri/Fastly/ModSecurity)
- Report diff between two scans, subdomain brute-force with wildcard detection
- Screenshot capture via headless Chromium (optional)
- Host-header false positive on CDN error pages fixed; 53 unit tests
### v8.5
- Directory fuzzing + backup file detection in sector 23
- GraphQL introspection and JWT weakness checks in sector 08
- Retry-After aware rate-limit handling in all requests
- CWE mapping extended (GraphQL, JWT, takeover, backup, listing)
- 47 unit tests; live-verified on example.com, no false positives
### v8.1
- All 27 sectors verified on example.com
- Full Scan auto-deletes intermediate sector files, only combined report stays
### v8.0
- Combined Full Scan report (English client HTML + Bangla learning MD)
- Confidence (high/medium/low) on every finding
- Second-source subdomain verification, similarity soft-404, capped risk score
- Sectors 25-30: Port Scan, JS Secrets, Takeover, Recovery, Deep Probe, CMS
### v7.0
- [12] SSL Checker, [13] Robots/Sitemap, [14] Cookie Checker
- [15] CORS Checker, [16] HTTP Methods, [17] Sensitive Files
- HTML report export alongside JSON + Markdown

## CLI Usage
```bash
python3 final.py                 # interactive menu
python3 final.py 12 example.com  # run one sector directly
python3 final.py --help
python3 final.py --version
python3 final.py -d example.com -s 08   # flag style, one sector
python3 final.py -d example.com --full  # flag style, full scan
python3 final.py -d example.com --full --interval 5  # one request every 5s
python3 final.py -d example.com --sectors 04,13 --yes  # selected sectors, combined report
python3 final.py --diff OLD.json NEW.json  # compare two scans
python3 final.py --screenshot example.com  # optional, needs Chromium
```

## Roadmap
See [ROADMAP.md](ROADMAP.md) for status, [SECURITY.md](SECURITY.md) for the security policy, and [SECURITY_TEST_MATRIX.md](SECURITY_TEST_MATRIX.md) for the 47-area regression matrix (188 tests).

## Safety guarantee
- Read-only: only GET/OPTIONS-style checks, never POST/PUT/DELETE, no payloads that change data
- No credential brute force, no exploitation, no file upload, no account creation
- Subdomain/directory wordlists are small, scope-guarded, and rate-limited
- Client-set request interval (default 1s, --interval N), never faster than instructed
- Findings are reported with evidence and fix advice, never exploited
- Only scan targets you own or are authorized to test

## Reports
- `*_client.html` - for the client: 100% English, polished, no mixed language
- `*_learn.md` - for the owner: Bangla-English mix, explains each bug, how an attacker uses it, and the fix
- Also JSON + Markdown + HTML for tooling
Full Scan (09) produces ONE combined report in `reports/`; copy the client file to Download to share it.
Every finding has severity, confidence (high/medium/low), status, CWE, evidence and fix. Client reports include an executive summary, scope/method, limitations, and a Checks Performed table (PASS/FAIL/UNKNOWN per sector).
Risk score is capped per severity so spam findings cannot distort the grade.

## Proof images (terminal proof for the client)
Every run (single sector, selected sectors, or full scan) also creates a terminal-style proof image in reports/client/, named *_proof.png (full scans may produce _proof1.png, _proof2.png, ... pages). It is rendered from the actual terminal output of that run, translated to 100% English, so it can be sent to the client as-is.

Copy the proof image(s) to the phone gallery / WhatsApp (Termux, one time only: termux-setup-storage and allow permission):

    ls -t reports/client/*_proof*.png | head
    mkdir -p /sdcard/Pictures/BugHunter-Pro
    cp reports/client/*_proof*.png /sdcard/Pictures/BugHunter-Pro/
    termux-media-scan /sdcard/Pictures/BugHunter-Pro/*.png

Then open Gallery, BugHunter-Pro album, and share the image on WhatsApp. To copy only the newest proof:

    cp "$(ls -t reports/client/*_proof*.png | head -1)" /sdcard/Pictures/BugHunter-Pro/

## Monitoring / retesting
- Retest: `python3 final.py --diff reports/my/OLD.json reports/my/NEW.json` shows FIXED / NEW / STILL OPEN and score change.
- Scheduled checks are opt-in via your own scheduler, never hidden background scans. Example (weekly, authorized target only):
  `0 9 * * 1 cd ~/BugHunter-Pro && python3 final.py example.com --full --yes >> monitor.log 2>&1`
- Only schedule targets you own or are authorized to test; keep --yes out if you want the prompt each run.

## Platforms
- Check yours first: `python3 final.py --doctor`
- Termux: `./install.sh`  |  Linux/macOS: `python3 -m pip install -r requirements.txt`  |  Windows: `py -m pip install -r requirements.txt`, run with `py final.py`
- Headless server: core scans fine; screenshot needs Chromium in PATH, report-opening is unsupported (use file paths).
- Honest status: developed on Termux (Android); CI 6/6 green on Ubuntu/Windows/macOS (Intel, macos-15-intel) x Python 3.11/3.12, 186 tests, at commit 01b794d (run 51705070882). macOS arm64 runner was capacity-blocked, so Intel runner is used.

## Phase 14
- Client PDF + findings CSV + SHA-256 sidecar auto-generated with every report save
- Saved profiles / multi-target queue: core.phase14 (each target authorized separately)
- Proof auto-export to gallery: BH_PROOF_GALLERY=1
- Client PDF/HTML/CSV/hash auto-download to Download/BugHunter-Pro (clear names, learning report excluded)
- Report See (menu 10): client HTML opens in the browser via a local server (127.0.0.1:8765), because browsers cannot read Termux private paths (content:// ERR_FILE_NOT_FOUND)

## Safety defaults (post v9.1.0 roadmap)
Sensitive-file sectors use HEAD/metadata only by default; set `BH_SENSITIVE=1` only with authorization for a bounded (4KB hard cap) body check. Request budget has a hard ceiling of 3000 (`BUGHUNTER_BUDGET` can only lower it). HTTP and raw-socket checks share one rate limiter.
Cross-platform: developed/tested on Termux (Android) and Linux; unit tests CI-verified 6/6 on Ubuntu/Windows/macOS (Intel) x Python 3.11/3.12. Interactive features are not manually tested on Windows/macOS: signal-based sector timeout (SIGALRM), 0600 permissions, and proof/gallery export may behave differently or be unavailable headless.
