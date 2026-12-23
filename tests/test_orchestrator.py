import unittest
from core.orchestrator import STAGES,stage_of,dedupe,completeness
from core.registry import REGISTRY
class T(unittest.TestCase):
 def test_10_stages_cover_all(self):
  self.assertEqual(len(STAGES),10)
  cov=set().union(*[s for _,s in STAGES])
  self.assertEqual(set(REGISTRY)-cov-{"60","61"},set())
  self.assertEqual(sum(len(s) for _,s in STAGES),len(cov))
 def test_stage_order(self): self.assertLess(stage_of("01"),stage_of("33"))
 def test_dedupe(self):
  f=[{"title":"A","severity":"low","evidence":"x"}]*2+[{"title":"A","severity":"low","evidence":"y"}]
  self.assertEqual(len(dedupe(f)),2)
 def test_completeness(self):
  self.assertEqual(completeness(3,["a","b","c"],[],[]),"COMPLETE")
  self.assertEqual(completeness(3,["a"],["b"],[]),"INCOMPLETE")
  self.assertEqual(completeness(3,["a","b"],[],["c"]),"COMPLETE_WITH_BLOCKED_BY_SAFETY")
  self.assertEqual(completeness(0,[],[],[]),"NOT_TESTED")
if __name__=="__main__": unittest.main()
