import unittest, tempfile, os, json
from core.source import scan_text, scan_dir, parse_deps, sbom, osv_query, match_cves
class T(unittest.TestCase):
    def test_patterns(self):
        code='q="SELECT * FROM u WHERE id=" + uid\nos.system(cmd)\neval(x)\nimport pickle; pickle.loads(d)\nhashlib.md5(p)\nr=requests.get(u, verify=False)\nkey="AKIA1234567890ABCDEF"'
        titles=[t for t,_,_ in scan_text(code,"a.py")]
        for t in ("SQL string concatenation","Command execution sink","Dynamic code execution",
                  "Unsafe deserialization","Weak hash (MD5/SHA1)","TLS verification disabled"):
            self.assertIn(t,titles)
        self.assertTrue(any("in source" in t for t in titles))
        self.assertEqual(scan_text("x=1+2\nprint(x)","a.py"),[])
    def test_dir_deps_sbom_cve(self):
        with tempfile.TemporaryDirectory() as td:
            open(os.path.join(td,"app.py"),"w",encoding="utf-8").write("eval(x)\n")
            os.makedirs(os.path.join(td,"node_modules"))
            open(os.path.join(td,"node_modules","x.js"),"w",encoding="utf-8").write("eval(y)\n")
            open(os.path.join(td,"requirements.txt"),"w",encoding="utf-8").write("requests==2.19.0\nflask>=2\n# comment\n")
            json.dump({"dependencies":{"lodash":"^4.17.20"}},open(os.path.join(td,"package.json"),"w",encoding="utf-8"))
            issues,n=scan_dir(td); self.assertEqual(n,2)  # app.py, requirements? no ext .txt skip, package.json
            self.assertEqual(len([i for i in issues if i[0]=="Dynamic code execution"]),1)
            deps=parse_deps(td)
            self.assertIn({"name":"requests","version":"2.19.0","ecosystem":"PyPI"},deps)
            self.assertIn({"name":"lodash","version":"4.17.20","ecosystem":"npm"},deps)
            self.assertEqual(sbom(deps)["bomFormat"],"CycloneDX")
            self.assertEqual(len(osv_query(deps)["queries"]),2)
            osv={"results":[{"vulns":[{"id":"GHSA-x","aliases":["CVE-2018-18074"],"database_specific":{"severity":"HIGH"}},{"id":"PYSEC-1","aliases":["CVE-2018-18074"]}]},{"vulns":[]}]}
            cves=match_cves(deps,osv)
            self.assertEqual(len(cves),1); self.assertIn("CVE-2018-18074",cves[0][2]); self.assertEqual(cves[0][1],"high")
if __name__=="__main__": unittest.main()
class SafeMethod(unittest.TestCase):
    def test_write_methods_blocked(self):
        from core.http_client import SafeClient
        from core.scope_guard import ScopeError
        c=SafeClient("example.com")
        for m in ("POST","PUT","DELETE","PATCH"):
            with self.assertRaises(ScopeError): c.request(m,"https://example.com/")
