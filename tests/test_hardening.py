import gzip, os, tempfile, unittest, zlib
from core.report import Report
class TestHardening(unittest.TestCase):
    def test_no_system_file_probe(self):
        for p in ("final.py","core/advanced.py"):
            s=open(p,encoding='utf-8').read()
            self.assertNotIn('"../../../../etc/passwd"',s,p)
            self.assertNotIn("root:x:0:0",s,p)
    def test_active_and_external_opt_in(self):
        s=open("final.py",encoding='utf-8').read()
        self.assertIn('BH_ACTIVE")=="1"',s)
        self.assertIn("gate as _gate",s); self.assertIn("gate_check",s)
        self.assertIn('BH_EXTERNAL")!="1"',s)
        self.assertIn("BLOCKED BY SAFETY",s)
        self.assertIn("Stage 9/10 Active Validation",s)
    def test_gzip_streaming_cap(self):
        s=open("core/http_client.py",encoding='utf-8').read()
        self.assertNotIn("gzip.decompress",s)
        bomb=gzip.compress(b"A"*5000000)
        d=zlib.decompressobj(31); out=d.decompress(bomb,1000001)
        self.assertLessEqual(len(out),1000001)
    def test_markdown_escape_and_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            r=Report("example.com")
            r.add("# Evil [x](http://bad) | pipe","high","line1\n## injected <script>","fix *now*")
            r.add_check("Check | x","PASS","detail\n# nope")
            j,m=r.save(folder=td)
            md=open(m,encoding='utf-8').read()
            self.assertIn("\\# Evil",md)
            self.assertNotIn("\n## injected",md)
            self.assertFalse([f for f in os.listdir(os.path.join(td,"my")) if f.endswith(".tmp")])
            html=open(os.path.join(td,"client",[f for f in os.listdir(os.path.join(td,"client")) if f.endswith(".html")][0]),encoding="utf-8").read()
            self.assertNotIn("<script>",html)
    def test_resume_revalidates_and_kind(self):
        s=open("final.py",encoding='utf-8').read()
        self.assertIn("BLOCKED resume target",s); self.assertIn('os.environ["BH_TARGET"]=_host',s)
        self.assertIn('"kind":kind',s)
        import json,os,tempfile
        from core import session
        with tempfile.TemporaryDirectory() as td:
            old=os.getcwd(); os.chdir(td); os.makedirs("reports")
            try:
                json.dump({"target":"example.com","kind":"advanced","done":[]},open("reports/.checkpoint_example.com_advanced.json","w",encoding='utf-8'))
                items=session.list_incomplete()
                self.assertEqual(items[0]["sector"],"60 Full Scan")
            finally: os.chdir(old)
    def test_cli_paths_scope_and_external(self):
        s=open("final.py",encoding='utf-8').read()
        self.assertGreaterEqual(s.count('os.environ["BH_TARGET"]=host'),3)
        self.assertIn('os.environ.get("BH_EXTERNAL")!="1"',s)  # --cve opt-in
        self.assertIn("--authcheck DOMAIN",s); self.assertIn("--idor URL_WITH_",s)
if __name__=="__main__": unittest.main()
class TestCRLF(unittest.TestCase):
    def test_header_crlf_blocked(self):
        from core.http_client import SafeClient
        from core.scope_guard import ScopeError
        c=SafeClient("example.com",delay=0)
        with self.assertRaises(ScopeError): c.get("https://example.com/",headers={"X-Test":"a\r\nInjected: 1"})
    def test_url_crlf_blocked(self):
        from core.http_client import SafeClient
        from core.scope_guard import ScopeError
        c=SafeClient("example.com",delay=0)
        with self.assertRaises(ScopeError): c.get("https://example.com/\r\nInjected: 1")
class TestScope(unittest.TestCase):
    def test_bad_targets(self):
        from core.scope_guard import parse_target, ScopeError
        for bad in ("ftp://example.com","https://user:pass@example.com","https://example.com:8080","127.0.0.1","localhost","https://example.local"):
            with self.assertRaises(ScopeError,msg=bad): parse_target(bad)
    def test_good_target(self):
        from core.scope_guard import parse_target
        self.assertEqual(parse_target("https://Example.COM/path"),"example.com")
