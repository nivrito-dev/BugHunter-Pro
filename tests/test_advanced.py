import unittest
from core.advanced import make_sectors
class Resp:
    def __init__(self,text="",status=200,headers=None):
        self.text=text;self.status_code=status;self.headers=headers or {}
class FakeReport:
    last=None
    def __init__(self,d): self.findings=[];self.checks=[];FakeReport.last=self
    def add(self,t,sev,ev="",rec="",confidence=None): self.findings.append((t,sev,ev))
    def add_check(self,n,s,detail=""): self.checks.append((n,s,detail))
    def save(self): return "j","m"
def build(handler):
    return make_sectors(handler,FakeReport,lambda t,c="":None,lambda n,t:None,lambda d,k:None,"","","","")
def titles(): return [f[0] for f in FakeReport.last.findings]
class TestAdvanced(unittest.TestCase):
    def test_all_27_registered(self):
        S=build(lambda u,**k:Resp())
        self.assertEqual(sorted(S),[str(i) for i in range(33,60)])
    def test_clickjacking_missing(self):
        S=build(lambda u,**k:Resp("<html>hi</html>")); S["47"]("example.com")
        self.assertIn("Clickjacking protection missing",titles())
    def test_clickjacking_ok(self):
        S=build(lambda u,**k:Resp("hi",headers={"X-Frame-Options":"DENY"})); S["47"]("example.com")
        self.assertNotIn("Clickjacking protection missing",titles())
    def test_sqli_error_differential(self):
        def h(u,**k):
            return Resp("SQL syntax error near" if "%27" in u or "'" in u else "ok page")
        S=build(h); S["33"]("example.com")
        self.assertTrue(any("SQL injection" in t for t in titles()))
    def test_xss_reflection(self):
        def h(u,**k):
            from urllib.parse import unquote
            return Resp(unquote(u))
        S=build(h); S["34"]("example.com")
        self.assertTrue(any("Reflected XSS" in t for t in titles()))
    def test_csrf_token_missing(self):
        html='<form method="post" action="/pay"><input name="amount"></form>'
        S=build(lambda u,**k:Resp(html)); S["35"]("example.com")
        self.assertIn("POST form without CSRF token",titles())
    def test_git_leak_soft404_guard(self):
        def h(u,**k):
            if "bh-notfound" in u: return Resp("not found page here",404)
            if ".git/HEAD" in u: return Resp("ref: refs/heads/main")
            return Resp("home")
        S=build(h); S["56"]("example.com")
        self.assertIn("Exposed file /.git/HEAD",titles())
    def test_soft404_no_false_leak(self):
        S=build(lambda u,**k:Resp("same soft page for everything")); S["56"]("example.com")
        self.assertFalse(any("Exposed file" in t for t in titles()))
    def test_outdated_jquery(self):
        S=build(lambda u,**k:Resp('<script src="jquery-1.12.4.min.js">')); S["52"]("example.com")
        self.assertTrue(any("Outdated jquery" in t for t in titles()))
    def test_idor_unknown_without_env(self):
        import os
        for k in ("BH_IDOR_URL","BH_COOKIE_A","BH_COOKIE_B"): os.environ.pop(k,None)
        S=build(lambda u,**k:Resp("hi")); S["37"]("example.com")
        self.assertEqual(FakeReport.last.checks[0][1],"UNKNOWN")
    def test_deserialization_indicator(self):
        S=build(lambda u,**k:Resp('O:8:"stdClass":0:{}')); S["59"]("example.com")
        self.assertTrue(any("Serialized data" in t for t in titles()))
    def test_waf_cloudflare(self):
        S=build(lambda u,**k:Resp("hi",headers={"CF-Ray":"abc"})); S["53"]("example.com")
        self.assertTrue(any("Cloudflare" in t for t in titles()))
if __name__=="__main__": unittest.main()
