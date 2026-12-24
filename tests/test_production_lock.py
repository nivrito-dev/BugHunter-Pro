import os,pathlib,unittest
from unittest import mock
from core.registry import gate,REGISTRY
from core.http_client import osv_json
from core.scope_guard import ScopeError
ROOT=pathlib.Path(__file__).resolve().parent.parent
class T(unittest.TestCase):
 def test_dual_gate_sectors(self):
  with mock.patch.dict(os.environ,{"BH_SENSITIVE":"0","BH_INFRA":"0"}):
   for ctx in ("single","combined","resume","cli","orchestrator"):
    self.assertFalse(gate("23",ctx,True)[0],ctx); self.assertFalse(gate("29",ctx,True)[0],ctx)
   self.assertFalse(gate("56","single",False)[0])
  with mock.patch.dict(os.environ,{"BH_SENSITIVE":"1"}):
   self.assertTrue(gate("23","single",True)[0]); self.assertFalse(gate("23","single",False)[0])
 def test_osv_allowlist(self):
  for m,p in (("DELETE","/v1/querybatch"),("POST","/v1/evil"),("GET","https://evil.example/")):
   with self.assertRaises(ScopeError): osv_json(m,p)
 def test_no_direct_http_or_shell(self):
  src=(ROOT/"final.py").read_text(encoding='utf-8')+"".join(p.read_text(encoding='utf-8') for p in (ROOT/"core").glob("*.py"))
  for bad in ("requests.get(","requests.post(","requests.head(","os.system(","shell=True","pickle.load"):
   self.assertNotIn(bad,src,bad)
 def test_checkpoint_validation_present(self):
  s=(ROOT/"final.py").read_text(encoding='utf-8')
  for k in ("checkpoint target/kind mismatch","checkpoint done list invalid","checkpoint finding invalid"):
   self.assertIn(k,s)
 def test_registry_complete(self):
  self.assertEqual(len([c for c in REGISTRY if c not in ("60","61")]),54)
if __name__=="__main__": unittest.main()
