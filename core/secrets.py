"""Secret Exposure Engine: never store/print the secret itself.
Evidence = mask + HMAC fingerprint (local key) so same secret can be
correlated across scans without revealing it."""
import hashlib,hmac,os,re
CONFIRMED="CONFIRMED"; POTENTIAL="POTENTIAL"; INCONCLUSIVE="INCONCLUSIVE"
NOT_TESTED="NOT_TESTED"; BLOCKED="BLOCKED_BY_SAFETY"
def _key():
 k=os.environ.get("BH_HMAC_KEY")
 if k: return k.encode()
 path=os.path.join("reports",".hmac_key")
 try: return open(path,"rb").read().strip()
 except OSError:
  os.makedirs("reports",exist_ok=True); k=os.urandom(32).hex().encode()
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,"wb") as f: f.write(k)
  return k
def fingerprint(value):
 return hmac.new(_key(),value.encode(),hashlib.sha256).hexdigest()[:16]
def mask(value): return "\u2022"*8+" fp:"+fingerprint(value)
def classify(name): return POTENTIAL if name.startswith("Generic") else CONFIRMED
