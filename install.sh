#!/data/data/com.termux/files/usr/bin/bash
pkg update -y && pkg install -y git python curl wget openssl dnsutils whois jq nano python-pillow
pip install -r requirements.txt
echo "Done! Run: python3 final.py"
