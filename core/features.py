"""WAF fingerprint, report diff, subdomain brute-force, screenshot."""
import json, os, shutil, socket, subprocess, uuid
from core.scope_guard import in_scope

WAF_SIGS = [
 ("Cloudflare", ("cf-ray","cf-cache-status"), ("__cf_bm","cf_clearance"), ("cloudflare",)),
 ("Akamai", ("x-akamai-transformed","akamai-grn"), ("ak_bmsc","bm_sz"), ("akamai",)),
 ("AWS WAF/CloudFront", ("x-amz-cf-id","x-amzn-requestid"), ("aws-waf-token",), ("cloudfront",)),
 ("Imperva/Incapsula", ("x-iinfo","x-cdn"), ("incap_ses","visid_incap"), ("incapsula","imperva")),
 ("Sucuri", ("x-sucuri-id","x-sucuri-cache"), ("sucuri_cloudproxy",), ("sucuri",)),
 ("Fastly", ("x-served-by","x-fastly-request-id"), (), ("fastly",)),
 ("ModSecurity", (), ("modsecurity",), ("mod_security","modsecurity")),
]
def waf_fingerprint(headers, body=""):
    h = {str(k).lower(): str(v).lower() for k, v in dict(headers).items()}
    cookies = h.get("set-cookie", ""); server = h.get("server", ""); b = (body or "")[:8000].lower()
    out = []
    for name, hdrs, cks, words in WAF_SIGS:
        ev = [x for x in hdrs if x in h] + [c for c in cks if c in cookies] + [w for w in words if w in server or w in b]
        # generic server/body word alone is weak: require header/cookie, or 2 signals
        strong = any(x in h for x in hdrs) or any(c in cookies for c in cks)
        if strong or len(ev) >= 2: out.append((name, ",".join(sorted(set(ev)))))
    return out

def _key(f): return f.get("stable_key") or (f.get("title","").strip().lower()+"|"+f.get("severity","").lower())
def diff_reports(old, new):
    if old.get("target") != new.get("target"):
        raise ValueError("Different targets: %s vs %s" % (old.get("target"), new.get("target")))
    o = {_key(f): f for f in old.get("findings", [])}; n = {_key(f): f for f in new.get("findings", [])}
    removed = [o[k] for k in sorted(o.keys()-n.keys())]
    # UNKNOWN check thakle removed finding FIXED bola jabe na, unverified
    unknown = any(c.get("status") == "UNKNOWN" for c in new.get("checks", []))
    return {"target": new.get("target"), "score_old": old.get("risk_score"), "score_new": new.get("risk_score"),
            "added": [n[k] for k in sorted(n.keys()-o.keys())],
            "removed": [] if unknown else removed,
            "unverified": removed if unknown else [],
            "unchanged": len(o.keys() & n.keys())}
def load_diff(p1, p2):
    with open(p1,encoding='utf-8') as a, open(p2,encoding='utf-8') as b: return diff_reports(json.load(a), json.load(b))

WORDLIST = "www mail ftp smtp pop imap webmail admin api dev staging test beta app portal blog shop store cdn static assets media img files download support help docs status monitor vpn remote gateway auth login sso account billing crm erp hr intranet internal qa uat sandbox demo backup db mysql postgres redis elastic kibana grafana jenkins git gitlab ci cd deploy k8s docker registry ns1 ns2 mx autodiscover sip voip chat forum wiki kb learn training jobs careers press news m mobile secure pay checkout".split()
def brute_subdomains(domain, resolver=None, words=None):
    """Scope-guarded: only <word>.<domain>; wildcard DNS detected and excluded."""
    resolve = resolver or (lambda h: __import__("core.scope_guard",fromlist=["check_public_ip"]).check_public_ip(h))
    def alive(h):
        if not in_scope(h, ["*."+domain]): return False
        try: resolve(h); return True
        except Exception: return False
    if alive("bh-nonexistent-"+uuid.uuid4().hex[:12]+"."+domain):
        return [], True
    return sorted({w+"."+domain for w in (words or WORDLIST) if alive(w+"."+domain)}), False

def capture_screenshot(domain, out=None):
    from core.scope_guard import validate
    domain, _ips = validate(domain)
    exe = next((shutil.which(x) for x in ("chromium","chromium-browser","google-chrome","google-chrome-stable","chrome") if shutil.which(x)), None)
    if not exe: return None, "Chromium nai. Install: pkg install chromium (Termux) / apt install chromium (Kali/Linux) / Chrome (Windows/macOS)"
    out = out or os.path.join("reports", domain+"_screenshot.png"); os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    r = subprocess.run([exe,"--headless","--no-sandbox","--disable-gpu","--window-size=1280,800",
                        "--host-resolver-rules=MAP "+domain+" "+_ips[0]+", MAP * ~NOTFOUND", "--screenshot="+out, "https://"+domain], capture_output=True, text=True, timeout=60)
    if r.returncode == 0 and os.path.isfile(out) and os.path.getsize(out) > 0: return out, "ok"
    return None, (r.stderr or "screenshot fail")[-200:]
