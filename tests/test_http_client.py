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
        self.c._check("https://sub.example.com/path")
    @patch("core.http_client.validate", return_value=("evil.com", []))
    def test_out_of_scope_blocked(self, _):
        with self.assertRaises(ScopeError):
            self.c._check("https://evil.com/")
        with self.assertRaises(ScopeError):
            self.c._check("https://notexample.com/")

if __name__ == "__main__":
    unittest.main()
