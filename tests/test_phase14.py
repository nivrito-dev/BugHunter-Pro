import os,tempfile,unittest
from core.report import Report
from core import phase14 as p
class Phase14(unittest.TestCase):
    def setUp(self):
        self.r=Report("example.com"); self.r.add("Missing HSTS","medium","no header","Enable HSTS","high")
        self.d=tempfile.mkdtemp()
    def test_pdf_csv_hash(self):
        pdf=p.report_pdf(self.r,self.d+"/r.pdf"); csvf=p.findings_csv(self.r,self.d+"/r.csv")
        self.assertTrue(open(pdf,"rb").read().startswith(b"%PDF"))
        self.assertIn("Missing HSTS",open(csvf,encoding="utf-8-sig").read())
        self.assertEqual(len(self.r.integrity_hash()),64)
        self.assertEqual(self.r.integrity_hash(),p.integrity_hash(self.r))
    def test_profile_and_multi(self):
        f=self.d+"/profiles.json"; p.save_profile("mine","https://Example.com/x","report","09",f)
        self.assertEqual(p.get_profile("mine",f)["target"],"example.com")
        out=p.multi_target(["example.com","example.com","google.com"],lambda t:t.upper(),lambda t:t=="example.com")
        self.assertEqual([x["status"] for x in out],["done","skipped-unauthorized"])
    def test_auto_export_opt_in(self):
        os.environ.pop("BH_PROOF_GALLERY",None)
        self.assertEqual(p.auto_export_proof(["x.png"],self.d),[])
if __name__=="__main__": unittest.main()
