import unittest
from core.scope_guard import validate, ScopeError, parse_target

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

class TestCredentialBlock(unittest.TestCase):
    def test_credentials_rejected(self):
        with self.assertRaises(ScopeError):
            parse_target("https://user:pass@example.com/")

from unittest.mock import patch
from core.scope_guard import check_public_ip

class TestPublicIp(unittest.TestCase):
    def _mock(self, ips):
        return patch("core.scope_guard.socket.getaddrinfo",
                     return_value=[(2,1,6,"",(ip,443)) for ip in ips])
    def test_public_ok(self):
        with self._mock(["93.184.216.34"]):
            self.assertEqual(check_public_ip("example.com"), ["93.184.216.34"])
    def test_non_public_blocked(self):
        for ip in ["127.0.0.1","10.0.0.1","192.168.1.1","172.16.0.1","169.254.1.1",
                   "100.64.0.1","0.0.0.0","::1","fe80::1","::ffff:127.0.0.1","::ffff:10.0.0.1"]:
            with self._mock([ip]):
                with self.assertRaises(ScopeError, msg=ip):
                    check_public_ip("example.com")
    def test_mixed_public_private_blocked(self):
        with self._mock(["93.184.216.34","127.0.0.1"]):
            with self.assertRaises(ScopeError):
                check_public_ip("example.com")
