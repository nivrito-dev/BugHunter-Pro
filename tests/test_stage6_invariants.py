import os, re, subprocess, sys, unittest
from core.registry import gate, REGISTRY, classification, MANUAL
from core.http_client import SafeClient
from core.scope_guard import ScopeError

class TestGateInvariant(unittest.TestCase):
    def test_unknown_fail_closed_all_contexts(self):
        for ctx in ("single","combined","resume"):
            self.assertFalse(gate("99",ctx,True,True,True)[0])
            self.assertFalse(gate("XX",ctx,True,True,True)[0])
    def test_combined_and_resume_need_optins(self):
        env=dict(os.environ); 
        for k in ("BH_ACTIVE","BH_SENSITIVE","BH_INFRA"): env.pop(k,None)
        old=dict(os.environ); os.environ.clear(); os.environ.update(env)
        try:
            for ctx in ("combined","resume"):
                self.assertFalse(gate("33",ctx)[0])   # active
                self.assertFalse(gate("17",ctx)[0])   # sensitive
                self.assertFalse(gate("25",ctx)[0])   # infra
                self.assertTrue(gate("04",ctx)[0])    # passive
                for code,(cls,_,_) in REGISTRY.items():
                    if cls==MANUAL: self.assertFalse(gate(code,ctx,True,True,True)[0])
        finally:
            os.environ.clear(); os.environ.update(old)
    def test_every_sector_in_final_is_registered(self):
        src=open("final.py",encoding='utf-8').read()
        m=re.search(r'SECTORS=\{([^}]*)\}',src)
        keys=re.findall(r'"(\d+)"\s*:',m.group(1))+[str(i) for i in range(33,60)]+["60","61"]
        for k in keys: self.assertIn(k,REGISTRY,"sector "+k+" unregistered")

class TestBudgetRate(unittest.TestCase):
    def test_budget_ceiling_and_invalid(self):
        for val,want in (("99999","3000"),("10","10")):
            out=subprocess.check_output([sys.executable,"-c",
              "from core.http_client import SafeClient;print(SafeClient.budget)"],
              env={**os.environ,"BUGHUNTER_BUDGET":val},text=True)
            self.assertEqual(out.strip(),want)
        r=subprocess.run([sys.executable,"-c","import core.http_client"],
              env={**os.environ,"BUGHUNTER_BUDGET":"abc"},capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_throttle_counts_and_blocks(self):
        old=SafeClient._count; SafeClient._count=SafeClient.budget
        try:
            with self.assertRaises(ScopeError): SafeClient.throttle("example.com")
        finally: SafeClient._count=old

class TestCaptureSession(unittest.TestCase):
    def test_capture_redacts_and_bounds(self):
        import io
        from core.capture import Tee, LINES
        LINES.clear(); t=Tee(io.StringIO())
        t.write("k AKIAIOSFODNN7EXAMPLE\n"+"x"*2000+"\n")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE"," ".join(LINES))
        self.assertTrue(all(len(l)<=500 for l in LINES))
    def test_corrupt_checkpoint_listed_not_silent(self):
        import tempfile
        from core import session
        old=session.DIR
        with tempfile.TemporaryDirectory() as td:
            session.DIR=td
            open(os.path.join(td,".checkpoint_x_basic.json"),"w",encoding="utf-8").write("{bad")
            kinds=[d["kind"] for d in session.list_incomplete()]
            session.DIR=old
        self.assertIn("corrupt",kinds)
if __name__=="__main__": unittest.main()
