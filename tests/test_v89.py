import os, tempfile, unittest, glob
from core import session
from core.report import Report, set_mode
class TestV89(unittest.TestCase):
 def test_mode_report_no_learn(self):
  set_mode("report"); j,m=Report("example.com").save(tempfile.mkdtemp())
  self.assertFalse(os.path.exists(m[:-3]+"_learn.md")); self.assertTrue(os.path.exists(os.path.join(os.path.dirname(os.path.dirname(m)),"client",os.path.basename(m)[:-3]+"_client.html")))
 def test_mode_solution_learn(self):
  set_mode("solution"); j,m=Report("example.com").save(tempfile.mkdtemp())
  self.assertTrue(os.path.exists(m[:-3]+"_learn.md"))
 def test_incomplete_marked(self):
  set_mode("solution"); r=Report("example.com"); r.incomplete=True
  j,m=r.save(tempfile.mkdtemp()); self.assertIn("INCOMPLETE",open(m,encoding='utf-8').read())
 def test_checkpoint_lifecycle(self):
  old=session.DIR; session.DIR=tempfile.mkdtemp(); session.PERF=os.path.join(session.DIR,".performance.json")
  try:
   session.start("example.com","04","report")
   items=session.list_incomplete(); self.assertEqual(len(items),1); self.assertEqual(items[0]["mode"],"report")
   session.finish("example.com","04"); self.assertEqual(session.list_incomplete(),[])
   session.record_perf("example.com","04",1.0,True); session.record_perf("example.com","04",3.0,False)
   p=session.perf_summary(); self.assertEqual(p["total_runs"],2); self.assertEqual(p["success_rate"],50.0)
   self.assertEqual(p["rows"][0]["avg"],2.0)
  finally: session.DIR=old
if __name__=="__main__": unittest.main()
