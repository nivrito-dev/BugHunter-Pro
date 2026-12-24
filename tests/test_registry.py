import os,re,unittest,pathlib
from unittest import mock
from core.registry import REGISTRY,ACTIVE_GATED,may_run,classification,DISABLED,gate
class T(unittest.TestCase):
 def test_all_sectors_registered(self):
  src=pathlib.Path("final.py").read_text(encoding='utf-8')
  keys=set(re.findall(r'"(\d\d)":s\d+',src))|{str(i) for i in range(33,60)}|{"60","61"}
  self.assertEqual(keys-set(REGISTRY),set())
 def test_unknown_disabled(self):
  self.assertEqual(classification("99"),DISABLED); self.assertFalse(may_run("99",True))
 def test_active_gated(self):
  for c in ACTIVE_GATED:
   self.assertFalse(may_run(c,False))
   with mock.patch.dict(os.environ,{"BH_SENSITIVE":"1"}): self.assertTrue(may_run(c,True))
 def test_gate_contexts(self):
  self.assertFalse(gate("99","single",True)[0])
  self.assertFalse(gate("99","combined",True)[0])
  for c in ("19","48","58"):
   self.assertIn(c,ACTIVE_GATED)
   self.assertFalse(gate(c,"combined",False)[0])
   self.assertTrue(gate(c,"combined",True)[0])
   self.assertFalse(gate(c,"single",False)[0]); self.assertTrue(gate(c,"single",True)[0])
if __name__=="__main__": unittest.main()
class T2(unittest.TestCase):
 def test_every_class_gated_in_combined(self):
  from core.registry import REGISTRY,CONTROLLED_ACTIVE,SENSITIVE,INFRA,MANUAL,PASSIVE
  for c,(cls,_,_) in REGISTRY.items():
   ok,_=gate(c,"combined",False,sensitive_opt_in=False,infra_opt_in=False)
   self.assertEqual(ok,cls==PASSIVE,c)
 def test_opt_ins_unlock_only_own_class(self):
  self.assertTrue(gate("33","combined",True,sensitive_opt_in=False,infra_opt_in=False)[0])
  self.assertFalse(gate("17","combined",True,sensitive_opt_in=False,infra_opt_in=False)[0])
  self.assertTrue(gate("17","combined",False,sensitive_opt_in=True,infra_opt_in=False)[0])
  self.assertFalse(gate("25","single",True,sensitive_opt_in=True,infra_opt_in=False)[0])
  self.assertTrue(gate("25","single",False,sensitive_opt_in=False,infra_opt_in=True)[0])
  self.assertFalse(gate("37","combined",True,sensitive_opt_in=True,infra_opt_in=True)[0])
  self.assertFalse(gate("33","resume",False,sensitive_opt_in=True,infra_opt_in=True)[0])
 def test_active_gated_is_registry_driven(self):
  from core.registry import REGISTRY,CONTROLLED_ACTIVE
  self.assertEqual(ACTIVE_GATED,{c for c,v in REGISTRY.items() if v[0]==CONTROLLED_ACTIVE})
