![Banner](banner.jpg)

# BugHunter-Pro v5.0

Advanced bug bounty reconnaissance tool for Termux and Linux. Works on non-rooted phones.

![Screenshot](screenshot.jpg)

## Features
- IP Geolocation + ASN
- Reverse IP Lookup
- Subdomain Finder (crt.sh)
- Email Security (SPF / DMARC)
- WAF + Security Headers Checker
- SSL Checker
- Wayback + Robots/Sitemap
- Full Scan with Security Score (A-F)
- HTML Report Generator

## Installation
    pkg install python -y
    pip install requests
    git clone https://github.com/nivrito-dev/BugHunter-Pro.git
    cd BugHunter-Pro
    python final.py

## Author
GitHub: https://github.com/nivrito-dev

### New Update
- [09] Full Scan - all sectors together
- [10] Reports - findings saved as JSON + Markdown
- Scope Guard - no requests outside allowed scope
- SafeClient - safe requests with timeout
- Tests: python3 -m unittest discover tests
