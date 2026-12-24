import os,unittest
from core.registry import REGISTRY,gate,CONTROLLED_ACTIVE,SENSITIVE,INFRA,MANUAL,PASSIVE,DISABLED
CTX=("single","combined","resume","advanced","beginner","cli","orchestrator")
class ActiveGate(unittest.TestCase):
 def test_every_active_sector_every_context(self):
  for c,(cls,_,_) in REGISTRY.items():
   for ctx in CTX:
    if cls==CONTROLLED_ACTIVE:
     self.assertFalse(gate(c,ctx,False,True,True)[0],(c,ctx))
     self.assertTrue(gate(c,ctx,True,True,True)[0],(c,ctx))
    if cls==SENSITIVE:
     self.assertFalse(gate(c,ctx,True,False,True)[0],(c,ctx))
     self.assertTrue(gate(c,ctx,True,True,True)[0],(c,ctx))
    if cls==INFRA:
     self.assertFalse(gate(c,ctx,True,True,False)[0],(c,ctx))
     self.assertTrue(gate(c,ctx,False,False,True)[0],(c,ctx))
    if cls in (MANUAL,DISABLED): self.assertFalse(gate(c,ctx,True,True,True)[0],(c,ctx))
    if cls==PASSIVE: self.assertTrue(gate(c,ctx,False,False,False)[0],(c,ctx))
 def test_malformed_fails_closed(self):
  for bad in ("yes",1,"1",None):
   self.assertFalse(gate("33","single",bad,True,True)[0])
  self.assertFalse(gate("33","bogus",True,True,True)[0])
  old=dict(os.environ)
  try:
   for v in ("yes","true","0",""): os.environ["BH_SENSITIVE"]=v; self.assertFalse(gate("17","single",True)[0])
  finally: os.environ.clear(); os.environ.update(old)
if __name__=="__main__": unittest.main()
from core.netinv import authorize_infra
class InfraGate(unittest.TestCase):
 def test_net_requires_infra_and_scope(self):
  self.assertFalse(authorize_infra("1.2.3.4",{})[0])
  self.assertFalse(authorize_infra("1.2.3.4",{"BH_ACTIVE":"1","BH_INFRA_SCOPE":"1.2.3.4"})[0])
  self.assertFalse(authorize_infra("1.2.3.4",{"BH_INFRA":"1"})[0])
  self.assertFalse(authorize_infra("1.2.3.4",{"BH_INFRA":"1","BH_INFRA_SCOPE":"5.6.7.0/24"})[0])
  self.assertFalse(authorize_infra("1.2.3.4",{"BH_INFRA":"yes","BH_INFRA_SCOPE":"1.2.3.4"})[0])
  self.assertFalse(authorize_infra("1.2.3.4",{"BH_INFRA":"1","BH_INFRA_SCOPE":"junk"})[0])
  self.assertTrue(authorize_infra("1.2.3.4",{"BH_INFRA":"1","BH_INFRA_SCOPE":"1.2.3.0/24"})[0])
from core.secrets import scan
class Secrets(unittest.TestCase):
 def test_categories_masked(self):
  samples={"AWS_CREDENTIAL":"AKIA"+"A"*16,"DATABASE_CREDENTIAL":"postgres://u:p4ssw0rd@db.internal/x",
   "PRIVATE_KEY":"-----BEGIN RSA PRIVATE KEY-----","GITHUB_TOKEN":"ghp_"+"a"*36,
   "PAYMENT_SECRET":"sk_live_"+"a"*24,"SLACK_WEBHOOK":"https://hooks.slack.com/services/T123ABC/B456DEF/aBcDeFgHiJkLmNoP"}
  for cat,val in samples.items():
   r=[f for f in scan("x="+val,"test") if f["category"]==cat]
   self.assertTrue(r,cat); self.assertNotIn(val,r[0]["evidence"])
   self.assertIn("[REDACTED: "+cat+"]",r[0]["evidence"])
 def test_private_key_header_only_note(self):
  r=scan("-----BEGIN OPENSSH PRIVATE KEY-----","/id_rsa")[0]
  self.assertIn("header only",r["method"])
class Capture(unittest.TestCase):
 def test_overflow_reported_bounded(self):
  import core.capture as cap,sys
  cap.LINES.clear(); cap.OVERFLOW[0]=0
  old=cap.MAX_LINES; cap.MAX_LINES=10
  try:
   t=cap.Tee(open(os.devnull,"w",encoding="utf-8"))
   for i in range(50): t.write("line "+str(i)+"\n")
   out=cap.take()
   self.assertLessEqual(len(out),11); self.assertIn("overflow",out[0]); self.assertIn("40",out[0])
  finally: cap.MAX_LINES=old
