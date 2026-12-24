import unittest,os,glob,tempfile
from core.report import Report
SECRET="AKIAIOSFODNN7EXAMPLE"
class T(unittest.TestCase):
 def test_no_secret_any_format(self):
  r=Report("example.com")
  r.add("Leak "+SECRET,"high","token="+SECRET+" <script>alert(1)</script>","fix "+SECRET)
  r.add_check("Check "+SECRET,"FAIL","detail "+SECRET)
  r.add("=2+5 formula","low","=cmd|' /C calc'!A0","x")
  _cwd=os.getcwd()
  with tempfile.TemporaryDirectory() as td:
   j,m=r.save(td)
   for p in glob.glob(td+"/**/*",recursive=True):
    if os.path.isfile(p):
     data=open(p,errors="ignore").read()
     self.assertNotIn(SECRET,data,p)
     self.assertNotIn("<script>alert",data,p) if p.endswith(".html") else None
   csv=[p for p in glob.glob(td+"/**/*.csv",recursive=True)]
   if csv:
    t=open(csv[0],encoding='utf-8').read(); self.assertNotIn("\n=2+5",t); self.assertIn("'=2+5",t)
 def test_external_default_off(self):
  os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
  s=open("final.py",encoding='utf-8').read(); self.assertIn('BH_EXTERNAL")!="1"',s)
if __name__=="__main__": unittest.main()
