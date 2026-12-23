#!/data/data/com.termux/files/usr/bin/bash
pkg update -y && pkg install -y git python curl wget openssl dnsutils whois jq nano python-pillow termux-api procps
pip install -r requirements.txt
termux-setup-storage
echo "Done! Run: python3 final.py"
echo ""
echo "Optional but recommended: install the Termux:API app (same source as Termux, F-Droid)"
echo "https://f-droid.org/packages/com.termux.api/"
echo "Then open it once and tap DISABLE BATTERY OPTIMIZATIONS."
echo "Without it the tool works fully, proof images just may not appear in Gallery instantly."
