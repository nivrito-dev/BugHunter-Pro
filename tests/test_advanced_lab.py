import unittest
from urllib.parse import unquote,urlparse,parse_qs
from core.advanced import make_sectors
class Resp:
    def __init__(self,text="",status=200,headers=None):
        self.text=text;self.status_code=status;self.headers=headers or {}
class FakeReport:
    last=None
    def __init__(self,d): self.findings=[];self.checks=[];FakeReport.last=self
    def add(self,t,sev,ev="",rec="",confidence=None): self.findings.append(t)
    def add_check(self,n,s,detail=""): self.checks.append((n,s))
    def save(self): return "j","m"
HOME='''<html><script src="jquery-1.12.4.min.js"></script>
<a href="/?id=1">item</a><a href="/?file=home">page</a><a href="/?url=https://x">go</a>
<a href="/oauth/authorize?response_type=code&redirect_uri=https://example.com/cb">login oauth</a>
<a href="/forgot-password">forgot</a><a href="/data.xml">xml</a>
<form method="post" action="/pay"><input name="amount"><input type="hidden" name="price" value="100">
<input type="hidden" name="role" value="user"><input name="quantity"></form>
<form method="get" action="/login"><input name="user"><input type="password" name="password"></form>
<form method="post" enctype="multipart/form-data" action="/up"><input type="file" name="f"></form>
<script>var s=new WebSocket("ws://example.com/socket"); el.innerHTML=location.hash;</script>
O:8:"stdClass":0:{}</html>'''
def lab(u,**k):
    p=urlparse(u); q=parse_qs(p.query); flat=unquote(u)
    hdrs=k.get("headers") or {}
    if "X-Forwarded-Host" in hdrs: return Resp("host is "+hdrs["X-Forwarded-Host"],headers={"Cache-Control":"public"})
    if p.path=="/.git/HEAD": return Resp("ref: refs/heads/main")
    if p.path=="/graphql": return Resp('{"data":{"__typename":"Query","__schema":{"queryType":{"name":"Query"}}}}')
    if "bh-notfound" in u: return Resp("Traceback (most recent call last) boom",404)
    if q.get("debug")==["bhx7k9"]: return Resp("DEBUG MODE ON "+"x"*2000)
    for v in q.values():
        v=v[0]
        if v.endswith("'"): return Resp("You have an error in your SQL syntax")
        if "bhx7k9" in v and '<>"' in v: return Resp("echo "+v)
        if "{{7*7}}" in v or "${7*7}" in v: return Resp("result 49bhx")
        if "etc/passwd" in v: return Resp("root:x:0:0:root:/root:/bin/bash")
        if "X-BH-Test" in v: return Resp("ok",headers={"X-BH-Test":"1"})
    return Resp(HOME,headers={"Set-Cookie":"session=abc; Path=/","Server":"Apache/2.4.49"})
S=make_sectors(lab,FakeReport,lambda t,c="":None,lambda n,t:None,lambda d,k:None,"","","","")
def run(code):
    S[code]("example.com"); return FakeReport.last.findings
class TestLab(unittest.TestCase):
    def test_lab_findings(self):
        expect={"33":"SQL injection","34":"Reflected XSS","35":"CSRF","36":"SSRF","38":"Login form uses GET",
        "39":"Session cookie missing","40":"OAuth","43":"Upload form","44":"Template injection",
        "45":"XML-processing","46":"Local file inclusion","47":"Clickjacking","48":"CRLF",
        "49":"Sensitive fields","50":"introspection","51":"Insecure WebSocket","52":"Outdated jquery",
        "54":"Version disclosure","55":"Price in hidden","56":"Exposed file","58":"X-Forwarded-Host",
        "59":"Serialized data"}
        for code,needle in expect.items():
            with self.subTest(sector=code):
                self.assertTrue(any(needle in t for t in run(code)),code+" -> "+str(run(code)))
    def test_param_discovery(self):
        run("57"); self.assertTrue(any("Parameters that change" in t for t in FakeReport.last.findings))
if __name__=="__main__": unittest.main()
