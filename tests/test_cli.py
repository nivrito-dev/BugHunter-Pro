import subprocess, sys, unittest
class TestCLI(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "final.py", *args],
                              capture_output=True, text=True, timeout=30)
    def test_help(self):
        r = self.run_cli("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("--full", r.stdout)
    def test_version(self):
        r = self.run_cli("--version")
        self.assertEqual(r.returncode, 0)
        self.assertIn("v9.1.0", r.stdout)
    def test_bad_usage_exit_2(self):
        r = self.run_cli("--bogus")
        self.assertEqual(r.returncode, 2)
    def test_sector_name_not_shadowed(self):
        src = open("final.py",encoding='utf-8').read()
        cli = src[src.index('if __name__=="__main__" and len(sys.argv)>1:'):]
        self.assertNotIn("sector=None", cli)
        self.assertNotIn("sector=args", cli)
if __name__ == "__main__":
    unittest.main()

class TestSafetyAudit(unittest.TestCase):
    def test_no_bypass_and_external_guard(self):
        s=open("final.py",encoding='utf-8').read()
        self.assertNotIn("requests.options",s)
        self.assertNotIn('request("TRACE"',s)
        self.assertIn("BH_NO_EXTERNAL",s)
        self.assertIn("delay=0 if _ext else 0.2",s)
