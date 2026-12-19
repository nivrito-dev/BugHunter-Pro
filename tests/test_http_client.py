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
