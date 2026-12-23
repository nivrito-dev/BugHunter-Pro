import gzip, os, tempfile, unittest, zlib
from core.report import Report
class TestHardening(unittest.TestCase):
    def test_no_system_file_probe(self):
        for p in ("final.py","core/advanced.py"):
            s=open(p).read()
            self.assertNotIn('"../../../../etc/passwd"',s,p)
            self.assertNotIn("root:x:0:0",s,p)
    def test_active_and_external_opt_in(self):
        s=open("final.py").read()
        self.assertIn('BH_ACTIVE")=="1"',s)
        self.assertIn("ACTIVE_GATED",s); self.assertIn("is_registered",s)
        self.assertIn('BH_EXTERNAL")!="1"',s)
        self.assertIn("BLOCKED BY SAFETY",s)
        self.assertIn("Stage 9/10 Active Validation",s)
    def test_gzip_streaming_cap(self):
        s=open("core/http_client.py").read()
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
            md=open(m).read()
            self.assertIn("\\# Evil",md)
            self.assertNotIn("\n## injected",md)
            self.assertFalse([f for f in os.listdir(os.path.join(td,"my")) if f.endswith(".tmp")])
            html=open(os.path.join(td,"client",[f for f in os.listdir(os.path.join(td,"client")) if f.endswith(".html")][0])).read()
            self.assertNotIn("<script>",html)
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
