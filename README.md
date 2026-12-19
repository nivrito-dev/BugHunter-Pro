![Banner](banner.jpg)

# BugHunter-Pro v8.5

Advanced bug bounty reconnaissance tool for Termux and Linux. Works on non-rooted phones.

![Screenshot](screenshot-v8.1.jpg)

## Features
- [01] Network & IP - geolocation, ASN, reverse IP
- [02] DNSSEC Check
- [03] Subdomain Finder (crt.sh)
- [04] Security Headers Checker
- [05] Server Sector
- [06] Database Sector - sensitive files check
- [07] Broken Sector
- [08] App / API Sector - GraphQL introspection, JWT alg/expiry, API discovery
- [09] Full Scan - all sectors together
- [10] Reports - findings saved as JSON + Markdown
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
- [26] JS Secret Scanner - API keys/JWT in JS files (masked)
- [27] Subdomain Takeover - dangling CNAME check
- [28] Missing Recovery - retries failed sectors via alternate sources
- [29] Deep Probe - reflected XSS / SQLi error checks (read-only)
- [30] CMS Detection - WordPress/Joomla/Drupal fingerprint
- Scope Guard - no requests outside the allowed scope
- SafeClient - safe requests with timeout

## Installation (Termux - fresh setup)

New Termux? Follow the steps. Everything needed for bug
bounty work + this tool gets installed.

Step 1 - Update Termux and allow storage access:

    pkg update && pkg upgrade -y
    termux-setup-storage

Step 2 - Install essential packages:

    pkg install -y git python curl wget openssl dnsutils whois jq nano

- git: download/update tools from GitHub
- python: run this tool
- curl / wget: manual HTTP testing
- openssl: SSL/TLS checking by hand
- dnsutils: dig / nslookup for DNS recon
- whois: domain ownership lookup
- jq: read JSON reports nicely
- nano: edit files in Termux

Step 3 - Download BugHunter-Pro + Python packages:

    git clone https://github.com/nivrito-dev/BugHunter-Pro.git
    cd BugHunter-Pro
    pip install --upgrade pip
    pip install -r requirements.txt

(requests + dnspython - the only two Python packages needed)

Step 4 - Run it:

    python3 final.py

Update later anytime:

    cd ~/BugHunter-Pro && git pull

Linux (Debian/Ubuntu): sudo apt install -y git python3 python3-pip curl dnsutils whois jq
then Step 3-4 with python3.

## Tests
    python3 -m unittest discover tests

## Roadmap
- [x] Report system (JSON + Markdown)
- [x] Scope Guard + SafeClient
- [x] Full Scan
- [x] Professional boxed menu UI
- [x] SSL Certificate Checker
- [x] HTML Report Generator
- [x] More sectors (SSL, Robots, Cookie, CORS, Methods, Sensitive Files)

## Rules
Only use on sites you have permission to test, such as bug bounty programs.

## Author
GitHub: https://github.com/nivrito-dev

## Reports
Full Scan (09) produces ONE combined report:
- `*_client.html` - polished 100% English report for the client
- `*_learn.md` - Bangla-English learning report for the owner
Every finding has severity + confidence (high/medium/low), evidence and fix.
Risk score is capped per severity so spam findings cannot distort the grade.
Reports are saved in `reports/`; copy the client file to Download to share it.

## Accuracy
- Subdomains verified via crt.sh + certspotter + DNS resolve
- Soft-404 detection by response similarity, not body length
- Open redirect checks the Location host, not substrings
- Duplicate/spam findings are capped automatically
- GraphQL/JWT findings parsed from real responses, not substring guesses
- Rate-limit (429/503) honours Retry-After, capped at 30s
- 47 unit tests, parsers verified against fixture responses

## Changelog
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
```

## Roadmap
See [ROADMAP.md](ROADMAP.md) for status and the accuracy plan.
- [25] Port Scan - 21 common ports, risky port alerts
- [26] JS Secret Scanner - API keys/JWT in JS files (masked in reports)
- [27] Subdomain Takeover - dangling CNAME check (crt.sh + fallback list)
- [28] Missing Recovery - retries failed sectors via alternate sources

## Safety guarantee
- Read-only: only GET/OPTIONS-style checks, never POST/PUT/DELETE, no payloads that change data
- No brute force, no exploitation, no file upload, no account creation
- 0.2s delay between requests to avoid load on the target
- Findings are reported with evidence and fix advice, never exploited
- Only scan targets you own or are authorized to test
- [29] Deep Probe - reflected XSS, SQLi, SSTI, LFI, DOM sinks (read-only markers)
- [30] CMS Detection - WordPress/Joomla/Drupal/Shopify/Wix + WP exposure checks

## Reports (two kinds)
- `*_client.html` - for the client: 100% English, polished, no mixed language
- `*_learn.md` - for the owner: Bangla-English mix, explains each bug, how an attacker uses it, and the fix
- Also JSON + Markdown + HTML for tooling
