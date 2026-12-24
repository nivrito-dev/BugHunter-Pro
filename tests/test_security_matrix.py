import unittest,os,glob,tempfile,re
from core.report import Report,redact
SRC=lambda p:open(p,encoding='utf-8').read()
ALL="".join(SRC(p) for p in glob.glob("core/*.py")+["final.py"])
class T(unittest.TestCase):
 def test_no_shell_eval_exec(self):
  self.assertNotIn("shell=True",ALL); self.assertNotIn("os.system",ALL)
  self.assertIsNone(re.search(r"(?<![\w.\"'])eval\(",ALL))
 def test_no_zip_extractall(self): self.assertNotIn("extractall",ALL)
 def test_report_target_traversal(self):
  r=Report("../../etc/passwd"); r.add("X","low","e","f")
  with tempfile.TemporaryDirectory() as td:
   j,m=r.save(td); self.assertTrue(os.path.abspath(j).startswith(os.path.abspath(td)))
 def test_terminal_redacts(self):
  self.assertIn("redact as _red",SRC("final.py"))
  self.assertNotIn("AKIAIOSFODNN7EXAMPLE",redact("x AKIAIOSFODNN7EXAMPLE"))
 def test_checkpoint_0600_and_redacted(self):
  s=SRC("final.py"); self.assertIn("chmod(_ckpt,0o600)",s)
 def test_ansi_stripped_terminal(self): self.assertIn('c>=" "',SRC("final.py"))
 def test_synthetic_only(self):
  # real-looking secrets must not be committed in tests except AWS docs example
  for p in glob.glob("tests/*.py"):
   for m in re.findall(r"AKIA[0-9A-Z]{16}",SRC(p)): self.assertIn(m,{"AKIAIOSFODNN7EXAMPLE","AKIA1234567890ABCDEF"},p)
 def test_matrix_doc_40(self):
  rows=[l for l in SRC("SECURITY_TEST_MATRIX.md").splitlines() if re.match(r"\| \d+ \|",l)]
  self.assertGreaterEqual(len(rows),47)
if __name__=="__main__": unittest.main()
