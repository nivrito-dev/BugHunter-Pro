import unittest
from core.parsers import parse_cookie, spf_issues, dmarc_issues

class TestParsers(unittest.TestCase):
    def test_cookie_value_not_flag(self):
        pc = parse_cookie("s=secure_httponly; Path=/")
        self.assertFalse(pc["secure"]); self.assertFalse(pc["httponly"])
    def test_cookie_flags(self):
        pc = parse_cookie("s=1; Secure; HttpOnly; SameSite=Lax")
        self.assertTrue(pc["secure"] and pc["httponly"])
        self.assertEqual(pc["samesite"], "lax")
    def test_spf_neutral_and_multiple(self):
        self.assertEqual(spf_issues(["v=spf1 ?all"])[0][0], "SPF ?all is neutral")
        self.assertEqual(spf_issues(["v=spf1 -all", "v=spf1 -all"])[0][1], "high")
    def test_dmarc_sp_not_p(self):
        titles = [t for t, _, _ in dmarc_issues(["v=DMARC1; p=reject; sp=none; rua=mailto:a@b.c"])]
        self.assertEqual(titles, [])

class TestCspHsts(unittest.TestCase):
    def test_csp_unsafe(self):
        from core.parsers import csp_issues
        titles=[t for t,_,_ in csp_issues("default-src 'self'; script-src 'unsafe-inline' *")]
        self.assertIn("CSP allows unsafe-inline scripts",titles)
        self.assertIn("CSP wildcard script source",titles)
    def test_csp_strict(self):
        from core.parsers import csp_issues
        v="default-src 'none'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
        self.assertEqual(csp_issues(v),[])
    def test_hsts_short(self):
        from core.parsers import hsts_issues
        self.assertEqual(len(hsts_issues("max-age=300")),2)
        self.assertEqual(hsts_issues("max-age=31536000; includeSubDomains"),[])

class TestCors(unittest.TestCase):
    def test_null_cred(self):
        from core.parsers import cors_issues
        self.assertEqual(cors_issues("null","null","true")[0][1],"high")
    def test_reflect_no_cred(self):
        from core.parsers import cors_issues
        self.assertEqual(cors_issues("https://evil.com","https://evil.com","")[0][1],"medium")
    def test_safe(self):
        from core.parsers import cors_issues
        self.assertEqual(cors_issues("https://evil.com","https://trusted.com","true"),[])

class TestCookieDeep(unittest.TestCase):
    def test_session_no_httponly(self):
        from core.parsers import cookie_issues
        self.assertIn("high",[s for _,s,_ in cookie_issues("sessionid=abc; Secure")])
    def test_host_prefix(self):
        from core.parsers import cookie_issues
        self.assertEqual(len(cookie_issues("__Host-id=1; Path=/app")),1)
        self.assertEqual(cookie_issues("__Host-id=1; Secure; Path=/; HttpOnly"),[])

class TestDkimCaa(unittest.TestCase):
    def test_dkim_missing(self):
        from core.parsers import dkim_issues
        self.assertEqual(len(dkim_issues([])),1)
    def test_dkim_revoked(self):
        from core.parsers import dkim_issues
        self.assertEqual(dkim_issues(["v=DKIM1; k=rsa; p="])[0][1],"medium")
    def test_caa(self):
        from core.parsers import caa_issues
        self.assertEqual(len(caa_issues([])),1)
        self.assertEqual(caa_issues(['0 issue "letsencrypt.org"']),[])

class TestMethods(unittest.TestCase):
    def test_trace_put(self):
        from core.parsers import method_issues
        r=method_issues("GET, TRACE","PUT, DELETE")
        self.assertEqual(len(r),3)
    def test_safe(self):
        from core.parsers import method_issues
        self.assertEqual(method_issues("GET, POST, HEAD"),[])

class TestSecrets(unittest.TestCase):
    def test_providers(self):
        from core.parsers import secret_scan
        t="AKIA"+"1"*16+" ghp_"+"A"*36+" sk_live_"+"B"*24
        self.assertEqual(len(secret_scan(t)),3)
    def test_placeholder(self):
        from core.parsers import secret_scan
        self.assertEqual(secret_scan('api_key="your_api_key_here_123456"'),[])
    def test_low_entropy(self):
        from core.parsers import secret_scan
        self.assertEqual(secret_scan('secret="aaaaaaaaaaaaaaaaaaaa"'),[])
    def test_dedupe_mask(self):
        from core.parsers import secret_scan
        k="AKIA"+"1"*16; r=secret_scan(k+" "+k)
        self.assertEqual(len(r),1); self.assertTrue(r[0][2].startswith("\u2022"*8+" fp:"))

class TestTakeover(unittest.TestCase):
    def test_match(self):
        from core.parsers import takeover_check
        self.assertEqual(takeover_check(["x.s3.amazonaws.com"],"NoSuchBucket"),"s3.amazonaws.com")
    def test_claimed(self):
        from core.parsers import takeover_check
        self.assertIsNone(takeover_check(["x.github.io"],"my blog"))
    def test_chain_second_hop(self):
        from core.parsers import takeover_check
        self.assertEqual(takeover_check(["a.example.net","b.herokuapp.com"],"No such app"),"herokuapp.com")
    def test_lookalike_no_match(self):
        from core.parsers import takeover_check
        self.assertIsNone(takeover_check(["evilgithub.io"],"There isn't a GitHub Pages site here"))

class TestPhase7Rest(unittest.TestCase):
    def test_fuzz(self):
        from core.parsers import fuzz_paths
        p=fuzz_paths(); self.assertIn("/admin/",p); self.assertIn("/backup.zip",p)
        self.assertEqual(len(p),len(set(p)))
    def test_retry(self):
        from core.parsers import retry_delay
        self.assertEqual(retry_delay(429,{"Retry-After":"999"},0),30.0)
        self.assertEqual(retry_delay(503,{},1),4.0)
        self.assertIsNone(retry_delay(429,{},2))
    def test_graphql(self):
        from core.parsers import graphql_issues
        self.assertEqual(len(graphql_issues('{"data":{"__schema":{"types":[1]}}}')),1)
        self.assertEqual(graphql_issues('{"errors":[]}'),[])
        self.assertEqual(graphql_issues('not json'),[])
    def test_jwt_none(self):
        from core.parsers import jwt_issues
        r=[x[0] for x in jwt_issues("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")]
        self.assertIn("JWT alg none",r); self.assertIn("JWT no expiry",r)
    def test_jwt_ok(self):
        from core.parsers import jwt_issues
        import base64,json
        e=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
        t=e({"alg":"RS256"})+"."+e({"exp":9999999999})+".sig"
        self.assertEqual(jwt_issues(t,now=1000),[])
