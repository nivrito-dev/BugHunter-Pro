"""Secret Exposure Engine: never store/print the secret itself.
Evidence = mask + HMAC fingerprint (local key outside reports/) so the
same secret can be correlated across scans without revealing it."""
import hashlib,hmac,os
CONFIRMED="CONFIRMED"; POTENTIAL="POTENTIAL"; INCONCLUSIVE="INCONCLUSIVE"
NOT_TESTED="NOT_TESTED"; BLOCKED="BLOCKED_BY_SAFETY"
def _key_path():
 return os.environ.get("BH_HMAC_KEY_FILE") or os.path.join(os.path.expanduser("~"),".bughunter_pro","hmac_key")
def _key():
 k=os.environ.get("BH_HMAC_KEY")
 if k: return k.encode()
 path=_key_path()
 try:
  data=open(path,"rb").read().strip()
  if data:
   try: os.chmod(path,0o600)
   except OSError: pass
   return data
 except OSError: pass
 # migrate legacy reports/.hmac_key (fingerprints stay stable)
 try:
  legacy=open(os.path.join("reports",".hmac_key"),"rb").read().strip()
 except OSError: legacy=b""
 try:
  os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
  try: os.chmod(os.path.dirname(path),0o700)
  except OSError: pass
  k=legacy or os.urandom(32).hex().encode()
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,"wb") as f: f.write(k)
  return k
 except FileExistsError:
  try: return open(path,"rb").read().strip() or None
  except OSError: return None
 except OSError:
  return legacy or None  # no predictable fallback
def fingerprint(value):
 k=_key()
 if not k: return "unavailable"
 return hmac.new(k,value.encode(),hashlib.sha256).hexdigest()[:16]
def mask(value): return "\u2022"*8+" fp:"+fingerprint(value)
def classify(name): return POTENTIAL if name.startswith("Generic") else CONFIRMED
import re as _re
CATEGORIES=[
 ("AWS_CREDENTIAL",r"(?:AKIA|ASIA)[0-9A-Z]{16}","critical"),
 ("GITHUB_TOKEN",r"gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{20,}","critical"),
 ("GITLAB_TOKEN",r"glpat-[0-9A-Za-z_-]{20,}","critical"),
 ("PAYMENT_SECRET",r"[sr]k_live_[0-9A-Za-z]{20,}","critical"),
 ("SLACK_TOKEN",r"xox[baprs]-[0-9A-Za-z-]{10,}","high"),
 ("GOOGLE_API_KEY",r"AIza[0-9A-Za-z_-]{35}","high"),
 ("SENDGRID_KEY",r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}","critical"),
 ("NPM_TOKEN",r"npm_[0-9A-Za-z]{36}","critical"),
 ("API_KEY",r"sk-(?:proj-)?[0-9A-Za-z_-]{20,}","high"),
 ("JWT",r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}","medium"),
 ("PRIVATE_KEY",r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----","critical"),
 ("DATABASE_CREDENTIAL",r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"<>]+","critical"),
 ("TELEGRAM_TOKEN",r"\b\d{8,10}:[0-9A-Za-z_-]{35}\b","high"),
 ("DISCORD_WEBHOOK",r"https://discord(?:app)?\.com/api/webhooks/\d+/[0-9A-Za-z_-]+","high"),
 ("SLACK_WEBHOOK",r"https://hooks\.slack\.com/services/[0-9A-Za-z/]+","high"),
 ("OAUTH_CLIENT_SECRET",r"(?i)client[_-]?secret['\"]?\s*[:=]\s*['\"]([0-9A-Za-z_\-]{16,})['\"]","high"),
 ("SMTP_CREDENTIAL",r"(?i)(?:smtp|mail)[_-]?(?:pass|password)['\"]?\s*[:=]\s*['\"]([^'\"]{8,})['\"]","high"),
 ("JWT_SIGNING_SECRET",r"(?i)jwt[_-]?(?:secret|signing[_-]?key)['\"]?\s*[:=]\s*['\"]([^'\"]{8,})['\"]","high"),
 ("DATABASE_CREDENTIAL",r"(?i)(?:db|database)[_-]?(?:pass|password)['\"]?\s*[:=]\s*['\"]([^'\"]{4,})['\"]","high"),
 ("GENERIC_SECRET",r"(?i)(?:api[_-]?key|secret|password|token)['\"]?\s*[:=]\s*['\"]([0-9A-Za-z_\-]{20,})['\"]","medium"),
]
def _entropy(s):
 from collections import Counter
 import math
 n=len(s); return -sum(c/n*math.log2(c/n) for c in Counter(s).values()) if n else 0
def scan(text,location=""):
 """Unified pipeline. Returns dicts; raw value never leaves this function."""
 out,seen=[],set()
 for cat,pat,sev in CATEGORIES:
  for m in _re.finditer(pat,text or ""):
   v=m.group(1) if m.groups() and m.group(1) else m.group(0)
   low=v.lower()
   if any(x in low for x in ("example","your_","xxxx","placeholder","changeme","dummy","sample","fake","redacted","000000")): continue
   if cat=="GENERIC_SECRET" and _entropy(v)<3.5: continue
   fp=fingerprint(v)
   if (cat,fp) in seen: continue
   seen.add((cat,fp))
   out.append({"category":cat,"severity":sev,"location":location,
    "evidence":"[REDACTED: "+cat+"] fp:"+fp,
    "confidence":"medium" if cat=="GENERIC_SECRET" else "high",
    "method":"pattern match"+(" (header only, key body not inspected)" if cat=="PRIVATE_KEY" else ""),
    "remediation":"Rotate/revoke this credential, move it server-side/secret manager, then retest: rescan and confirm fingerprint gone"})
 return out
