import os, tempfile, time, unittest
from unittest.mock import patch
import core.report_trash as rt
class TestTrash(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); os.chdir(self.tmp.name); os.makedirs("reports")
        open("reports/a.json","w",encoding='utf-8').write("{}"); open("reports/a.html","w",encoding='utf-8').write("x")
    def tearDown(self): os.chdir("/"); self.tmp.cleanup()
    def test_delete_and_recover(self):
        n,_=rt.delete_all(); self.assertEqual(n,2)
        self.assertEqual(os.listdir("reports"),[".trash"])
        self.assertEqual(rt.recover(),2)
        self.assertTrue(os.path.exists("reports/a.json"))
    def test_auto_delete_after_3_days(self):
        t=time.time(); rt.delete_all(now=t)
        self.assertEqual(rt.purge_old(now=t+2*86400),0)
        self.assertEqual(rt.purge_old(now=t+3*86400+1),1)
        self.assertEqual(rt.recover(now=t+3*86400+2),0)
if __name__=="__main__": unittest.main()
