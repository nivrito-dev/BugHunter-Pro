import unittest
from unittest.mock import patch
from core.http_client import SafeClient
from core.scope_guard import ScopeError

class TestSafeClient(unittest.TestCase):
    def setUp(self):
        self.c = SafeClient("example.com", delay=0)
    @patch("core.http_client.validate", return_value=("example.com", []))
    def test_same_host_ok(self, _):
        self.c._check("https://example.com/path")
        self.c._check("https://example.com/path")
    @patch("core.http_client.validate", return_value=("evil.com", []))
    def test_out_of_scope_blocked(self, _):
        with self.assertRaises(ScopeError):
            self.c._check("https://evil.com/")
        with self.assertRaises(ScopeError):
            self.c._check("https://notexample.com/")

if __name__ == "__main__":
    unittest.main()

class TestWwwTwin(unittest.TestCase):
    def test_www_twin_allowed_other_sub_blocked(self):
        from unittest.mock import patch
        from core.http_client import SafeClient
        from core.scope_guard import ScopeError
        c = SafeClient("example.com")
        with patch("core.http_client.validate", return_value=("x", [])):
            c._check("https://www.example.com/")  # apex -> www ok
            c._check("https://example.com/")
            self.assertRaises(ScopeError, c._check, "https://api.example.com/")
            self.assertRaises(ScopeError, c._check, "https://evil.com/")
        c2 = SafeClient("www.example.com")
        with patch("core.http_client.validate", return_value=("x", [])):
            c2._check("https://example.com/")  # www -> apex ok

class TestCanonical(unittest.TestCase):
    def test_twin(self):
        from core.http_client import canonical_twin
        self.assertEqual(canonical_twin("a.com","https://www.a.com/x"),"www.a.com")
        self.assertEqual(canonical_twin("www.a.com","https://a.com/"),"a.com")
        self.assertEqual(canonical_twin("a.com","https://api.a.com/"),"a.com")
        self.assertEqual(canonical_twin("a.com",""),"a.com")

class TestRedirectGuard(unittest.TestCase):
    def _client(self, location):
        from types import SimpleNamespace
        c = SafeClient("example.com", delay=0)
        def fake_once(method, url, headers, params, timeout, **kw):
            c._check(url)  # real scope check on every hop
            return SimpleNamespace(status_code=302, headers={"Location": location})
        c._once = fake_once
        return c
    def test_redirect_to_evil_blocked(self):
        with patch("core.http_client.validate", return_value=("x", [])):
            with self.assertRaises(ScopeError):
                self._client("https://evil.com/").get("https://example.com/")
    def test_redirect_to_private_blocked(self):
        with patch("core.http_client.validate", return_value=("x", [])):
            with self.assertRaises(ScopeError):
                self._client("https://127.0.0.1/admin").get("https://example.com/")
    def test_redirect_downgrade_blocked(self):
        with patch("core.http_client.validate", return_value=("x", [])):
            with self.assertRaises(ScopeError):
                self._client("http://example.com/").get("https://example.com/")
    def test_redirect_loop_capped(self):
        with patch("core.http_client.validate", return_value=("x", [])):
            with self.assertRaises(ScopeError):
                self._client("https://example.com/loop").get("https://example.com/")

class TestBudgetRate(unittest.TestCase):
    def test_budget_blocks(self):
        c = SafeClient("example.com", delay=0)
        old = SafeClient._count
        try:
            SafeClient._count = SafeClient.budget
            with patch("core.http_client.validate", return_value=("x", ["93.184.216.34"])):
                with self.assertRaises(ScopeError):
                    c._once("GET", "https://example.com/", None, None, 1)
        finally:
            SafeClient._count = old


class TestHostOverride(unittest.TestCase):
    def _hdrs(self, headers, **kw):
        c = SafeClient("example.com", delay=0)
        c._check = lambda url: ["93.184.216.34"]
        sent = {}
        class FakeResp:
            status = 200
            def getheaders(self): return []
            def read(self, n):
                if getattr(self,"_done",False): return b""
                self._done=True; return b"ok"
        class FakeConn:
            def __init__(self, *a, **k): self.sock = None
            def request(self, m, p, headers=None): sent.update(headers or {})
            def getresponse(self): return FakeResp()
            def close(self): pass
        with patch("core.http_client.socket.create_connection", return_value=object()), \
             patch("core.http_client.ssl.create_default_context") as ctx, \
             patch("core.http_client.http.client.HTTPConnection", FakeConn):
            ctx.return_value.wrap_socket.return_value = object()
            c.get("https://example.com/", headers=headers, **kw)
        return sent
    def test_host_stripped_by_default(self):
        self.assertEqual(self._hdrs({"Host": "evil.example.com"})["Host"], "example.com")
    def test_host_override_example_only(self):
        self.assertEqual(self._hdrs({"Host": "evil.example.com"}, allow_host=True)["Host"], "evil.example.com")
        self.assertEqual(self._hdrs({"Host": "attacker.com"}, allow_host=True)["Host"], "example.com")
