def parse_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=")[0].strip() if parts else ""
    attrs = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1); attrs[k.strip().lower()] = v.strip()
        elif p:
            attrs[p.lower()] = True
    return {"name": name, "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": str(attrs.get("samesite", "")).lower()}

def spf_issues(txts):
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf: return [("Missing SPF record", "medium", "No v=spf1 TXT")]
    issues = []
    if len(spf) > 1:
        issues.append(("Multiple SPF records", "high", f"{len(spf)} records"))
    rec = spf[0]; low = rec.lower()
    if "+all" in low: issues.append(("SPF +all allows anyone", "high", rec))
    elif "?all" in low: issues.append(("SPF ?all is neutral", "medium", rec))
    elif "~all" in low: issues.append(("SPF ~all softfail", "low", rec))
    elif "-all" not in low and "redirect=" not in low:
        issues.append(("SPF missing all mechanism", "medium", rec))
    lookups = sum(low.count(m) for m in ("include:", "a:", "mx:", "ptr", "exists:", "redirect="))
    if lookups > 10:
        issues.append(("SPF too many DNS lookups", "medium", f"{lookups} lookups"))
    return issues

def dmarc_issues(txts):
    dm = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not dm: return [("Missing DMARC record", "medium", "No _dmarc TXT")]
    tags = {}
    for part in dm[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1); tags[k.strip().lower()] = v.strip().lower()
    issues = []
    if tags.get("p") == "none":
        issues.append(("DMARC policy none", "low", dm[0]))
    if tags.get("pct", "100") != "100":
        issues.append(("DMARC pct below 100", "low", dm[0]))
    if "rua" not in tags:
        issues.append(("DMARC missing rua reporting", "info", dm[0]))
    return issues

def csp_issues(value):
    if not value: return []
    dirs = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks: dirs[toks[0].lower()] = [t.lower() for t in toks[1:]]
    issues = []
    script = dirs.get("script-src", dirs.get("default-src", []))
    if "'unsafe-inline'" in script:
        issues.append(("CSP allows unsafe-inline scripts", "medium", value[:120]))
    if "'unsafe-eval'" in script:
        issues.append(("CSP allows unsafe-eval", "medium", value[:120]))
    if "*" in script:
        issues.append(("CSP wildcard script source", "high", value[:120]))
    if "data:" in script:
        issues.append(("CSP allows data: scripts", "low", value[:120]))
    if "object-src" not in dirs and "'none'" not in dirs.get("default-src", []):
        issues.append(("CSP missing object-src none", "low", value[:120]))
    if "frame-ancestors" not in dirs:
        issues.append(("CSP missing frame-ancestors", "low", value[:120]))
    return issues

def hsts_issues(value):
    if not value: return []
    low = value.lower(); issues = []
    age = 0
    for part in low.split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try: age = int(part.split("=", 1)[1])
            except ValueError: pass
    if age < 31536000:
        issues.append(("HSTS max-age too short", "low", value))
    if "includesubdomains" not in low:
        issues.append(("HSTS missing includeSubDomains", "info", value))
    return issues

def tls_issues(proto, cipher):
    issues = []
    if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        issues.append(("Outdated TLS protocol " + str(proto), "medium", str(proto)))
    c = (cipher or "").upper()
    for weak in ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ADH", "AECDH"):
        if weak in c:
            issues.append(("Weak TLS cipher " + weak, "medium", cipher))
            break
    return issues

def cors_issues(origin, acao, acac):
    cred = (acac or "").lower() == "true"
    if acao == "*" and cred:
        return [("CORS wildcard with credentials", "high", acao)]
    if origin and acao == origin:
        if origin == "null":
            return [("CORS null origin trusted", "high" if cred else "medium", acao)]
        return [("CORS origin reflection", "high" if cred else "medium", origin)]
    if acao == "*":
        return [("CORS wildcard", "low", acao)]
    return []

def cookie_issues(raw):
    pc = parse_cookie(raw)
    parts = [p.strip() for p in raw.split(";")]
    attrs = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1); attrs[k.strip().lower()] = v.strip()
    name = pc["name"]; issues = []
    if name.startswith("__Host-") and (not pc["secure"] or attrs.get("path", "/") != "/" or "domain" in attrs):
        issues.append(("Cookie __Host- prefix violated", "medium", name))
    if name.startswith("__Secure-") and not pc["secure"]:
        issues.append(("Cookie __Secure- prefix without Secure", "medium", name))
    if attrs.get("domain", "").startswith("."):
        issues.append(("Cookie Domain too broad", "low", name + " Domain=" + attrs["domain"]))
    try:
        if int(attrs.get("max-age", 0)) > 34560000:
            issues.append(("Cookie lifetime over 400 days", "low", name))
    except ValueError:
        issues.append(("Cookie invalid Max-Age", "info", name))
    if any(s in name.lower() for s in ("sess", "auth", "token", "jwt")) and not pc["httponly"]:
        issues.append(("Session cookie without HttpOnly", "high", name))
    return issues

def dkim_issues(txts):
    recs = [t for t in txts if "v=dkim1" in t.lower() or "k=rsa" in t.lower() or "p=" in t.lower()]
    if not recs: return [("DKIM record not found", "low", "common selectors")]
    issues = []
    for rec in recs:
        tags = {}
        for part in rec.split(";"):
            if "=" in part:
                k, v = part.split("=", 1); tags[k.strip().lower()] = v.strip()
        if not tags.get("p"):
            issues.append(("DKIM key revoked or empty", "medium", rec[:80]))
        elif len(tags["p"]) < 200:
            issues.append(("DKIM key likely under 1024-bit", "medium", str(len(tags["p"])) + " chars"))
        if tags.get("t", "").lower() == "y":
            issues.append(("DKIM in test mode", "low", rec[:80]))
    seen=set(); out=[]
    for i in issues:
        if i[0] not in seen: seen.add(i[0]); out.append(i)
    return out

def caa_issues(recs):
    if not recs: return [("Missing CAA record", "low", "No CAA")]
    low = " ".join(recs).lower()
    if "issue" not in low:
        return [("CAA without issue property", "low", recs[0][:80])]
    return []

def method_issues(allow, acam=""):
    methods = {m.strip().upper() for m in (allow + "," + acam).split(",") if m.strip()}
    issues = []
    for m in sorted(methods & {"TRACE", "TRACK", "CONNECT"}):
        issues.append((m + " method enabled", "medium", m))
    for m in sorted(methods & {"PUT", "DELETE", "PATCH"}):
        issues.append((m + " method enabled", "low", m))
    return issues

import re as _re, math as _math
SECRET_PATTERNS=[
 ("AWS Access Key",r"(?:AKIA|ASIA)[0-9A-Z]{16}","critical"),
 ("GitHub Token",r"gh[pousr]_[0-9A-Za-z]{36,}","critical"),
 ("Stripe Live Key",r"[sr]k_live_[0-9A-Za-z]{20,}","critical"),
 ("Slack Token",r"xox[baprs]-[0-9A-Za-z-]{10,}","high"),
 ("Google API Key",r"AIza[0-9A-Za-z_-]{35}","high"),
 ("SendGrid Key",r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}","critical"),
 ("Private Key",r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:\s*[0-9A-Za-z+/=]{16,})?","critical"),
 ("GitHub Fine-grained Token",r"github_pat_[0-9A-Za-z_]{20,}","critical"),
 ("GitLab Token",r"glpat-[0-9A-Za-z_-]{20,}","critical"),
 ("npm Token",r"npm_[0-9A-Za-z]{36}","critical"),
 ("OpenAI-style Key",r"sk-(?:proj-)?[0-9A-Za-z_-]{20,}","high"),
 ("JWT Token",r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}","medium"),
]
def _entropy(s):
    from collections import Counter
    n=len(s)
    return -sum(c/n*_math.log2(c/n) for c in Counter(s).values())
def secret_scan(text):
    from core.secrets import mask as _mask
    out,seen=[],[]
    for name,pat,sev in SECRET_PATTERNS:
        for m in _re.finditer(pat,text):
            v=m.group(0)
            import hashlib as _hl
            _h=_hl.sha256(v.encode()).hexdigest()
            if _h in seen: continue
            seen.append(_h)
            out.append((name+" in JS",sev,_mask(v)))
    pat=r"(?i)(?:api[_-]?key|secret|password|token)['\"]?\s*[:=]\s*['\"]([0-9A-Za-z_\-]{20,})['\"]"
    for m in _re.finditer(pat,text):
        v=m.group(1); low=v.lower()
        if any(x in low for x in ("example","your_","xxxx","placeholder","changeme","dummy","sample","fake","redacted","test_key","000000")): continue
        import hashlib as _hl
        _h=_hl.sha256(v.encode()).hexdigest()
        if _entropy(v)<3.5 or _h in seen: continue
        seen.append(_h)
        out.append(("Generic Secret in JS","medium",_mask(v)))
    return out

TAKEOVER_FINGERS={
 "github.io":"There isn't a GitHub Pages site here",
 "herokuapp.com":"No such app",
 "netlify.app":"Not Found - Request ID",
 "s3.amazonaws.com":"NoSuchBucket",
 "azurewebsites.net":"404 Web Site not found",
 "cloudapp.net":"404 Web Site not found",
 "trafficmanager.net":"404 Web Site not found",
 "shopify.com":"Sorry, this shop is currently unavailable",
 "fastly.net":"Fastly error: unknown domain",
 "pantheonsite.io":"The gods are wise",
 "wordpress.com":"Do you want to register",
 "tumblr.com":"There's nothing here",
 "ghost.io":"The thing you were looking for is no longer here",
 "surge.sh":"project not found",
 "bitbucket.io":"Repository not found",
 "gitlab.io":"The page you're looking for could not be found",
 "webflow.io":"The page you are looking for doesn't exist",
 "zendesk.com":"Help Center Closed",
 "readme.io":"Project doesnt exist",
 "helpscoutdocs.com":"No settings were found for this company",
}
def takeover_check(chain, body):
    for cname in chain:
        c=cname.rstrip(".").lower()
        for svc, sig in TAKEOVER_FINGERS.items():
            if c==svc or c.endswith("."+svc):
                return svc if sig.lower() in body.lower() else None
    return None

def fuzz_paths():
    dirs=["admin","login","dashboard","api","uploads","files","backup","backups","images","assets","static","data","docs","private","tmp","logs","config",".git","wp-admin","phpmyadmin","server-status","actuator","swagger","graphql"]
    paths=["/"+x+"/" for x in dirs]
    for base in ("backup","config","database","db","dump","site","www"):
        for ext in (".zip",".tar.gz",".sql",".bak",".old"):
            paths.append("/"+base+ext)
    return paths
def retry_delay(status, headers, attempt):
    if status not in (429,502,503,504) or attempt>=2: return None
    ra=(headers or {}).get("Retry-After","")
    try: return min(float(ra),30.0)
    except Exception: return 2.0*(attempt+1)

def graphql_issues(body):
    import json
    try: data=json.loads(body)
    except Exception: return []
    schema=(data.get("data") or {}).get("__schema")
    if schema and schema.get("types"):
        return [("GraphQL introspection enabled","medium",str(len(schema["types"]))+" types exposed")]
    return []
def jwt_issues(token, now=None):
    import base64,json,time
    parts=token.strip().split(".")
    if len(parts)!=3: return [("Malformed JWT","low","not 3 parts")]
    def dec(p):
        return json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))
    try: head,payload=dec(parts[0]),dec(parts[1])
    except Exception: return [("Malformed JWT","low","bad base64/json")]
    out=[]; alg=str(head.get("alg","")).lower()
    if alg=="none": out.append(("JWT alg none","critical","alg=none"))
    if alg.startswith("hs"): out.append(("JWT HMAC alg, weak secret check koro","low","alg="+alg))
    if not parts[2]: out.append(("JWT empty signature","critical","no signature"))
    exp=payload.get("exp")
    if not exp: out.append(("JWT no expiry","medium","exp missing"))
    elif exp < (now or time.time()): out.append(("JWT expired","low","exp passed"))
    return out
