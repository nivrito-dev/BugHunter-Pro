import re,unittest,pathlib
from core.registry import REGISTRY,ACTIVE_GATED,may_run,classification,DISABLED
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
if __name__=="__main__": unittest.main()
