import re,unittest,pathlib
from core.registry import REGISTRY,ACTIVE_GATED,may_run,classification,DISABLED,gate
class T(unittest.TestCase):
 def test_all_sectors_registered(self):
  src=pathlib.Path("final.py").read_text()
  keys=set(re.findall(r'"(\d\d)":s\d+',src))|{str(i) for i in range(33,60)}|{"60","61"}
  self.assertEqual(keys-set(REGISTRY),set())
 def test_unknown_disabled(self):
  self.assertEqual(classification("99"),DISABLED); self.assertFalse(may_run("99",True))
 def test_active_gated(self):
  for c in ACTIVE_GATED:
   self.assertFalse(may_run(c,False)); self.assertTrue(may_run(c,True))
 def test_gate_contexts(self):
  self.assertFalse(gate("99","single",True)[0])
  self.assertFalse(gate("99","combined",True)[0])
  for c in ("19","48","58"):
   self.assertIn(c,ACTIVE_GATED)
   self.assertFalse(gate(c,"combined",False)[0])
   self.assertTrue(gate(c,"combined",True)[0])
   self.assertTrue(gate(c,"single",False)[0])
if __name__=="__main__": unittest.main()
