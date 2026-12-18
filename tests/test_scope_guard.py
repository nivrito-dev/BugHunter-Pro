import unittest
from core.scope_guard import validate, ScopeError

class TestScopeGuard(unittest.TestCase):
    def test_valid(self):
        host, _ = validate("example.com", ["example.com"], resolve=False)
        self.assertEqual(host, "example.com")
    def test_wildcard(self):
        host, _ = validate("sub.example.com", ["*.example.com"], resolve=False)
        self.assertEqual(host, "sub.example.com")
    def test_blocked(self):
        for t in ["127.0.0.1", "localhost", "192.168.1.1",
                  "https://example.com:8080", "evil.com", "bad_host!.com"]:
            with self.assertRaises(ScopeError):
                validate(t, ["example.com", "*.example.com"], resolve=False)

if __name__ == "__main__":
    unittest.main()
