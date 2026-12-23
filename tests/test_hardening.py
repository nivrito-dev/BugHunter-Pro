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
        self.assertIn("Part 4/4 Active Validation",s)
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
