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
