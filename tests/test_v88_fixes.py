import unittest
from unittest.mock import patch, MagicMock
from core.scope_guard import is_subdomain, ScopeError
from core.http_client import SafeClient

class TestSubdomain(unittest.TestCase):
    def test_exact_and_sub(self):
        self.assertTrue(is_subdomain("example.com","example.com"))
        self.assertTrue(is_subdomain("api.example.com","example.com"))
    def test_lookalike_blocked(self):
        self.assertFalse(is_subdomain("notexample.com","example.com"))
        self.assertFalse(is_subdomain("example.com.evil.com","example.com"))

class TestPinning(unittest.TestCase):
    def test_connects_to_validated_ip_only(self):
        import core.http_client as _hc; _hc._SSL_CTX=None
        c=SafeClient("example.com",delay=0)
        sock=MagicMock(); sock.makefile.return_value.readline.side_effect=[b"HTTP/1.1 200 OK\r\n",b"Content-Type: text/plain\r\n",b"\r\n",b""]
        # http.client reads via makefile; simpler: patch HTTPConnection
        with patch("core.http_client.validate",return_value=("example.com",["93.184.216.34"])), \
             patch("core.http_client.socket.create_connection",return_value=MagicMock()) as cc, \
             patch("core.http_client.ssl.create_default_context") as ctx, \
             patch("core.http_client.http.client.HTTPConnection") as HC:
            ctx.return_value.wrap_socket.return_value=MagicMock()
            resp=HC.return_value.getresponse.return_value
            resp.status=200; resp.getheaders.return_value=[("Content-Type","text/plain")]; resp.read.side_effect=[b"ok",b""]
            r=c.get("https://example.com/")
            self.assertEqual(cc.call_args[0][0],("93.184.216.34",443))
            self.assertEqual(ctx.return_value.wrap_socket.call_args[1]["server_hostname"],"example.com")
            self.assertEqual(r.text,"ok")
    def test_strict_external_no_twin(self):
        c=SafeClient("crt.sh",delay=0,strict=True)
        with patch("core.http_client.validate",return_value=("crt.sh",["1.2.3.4"])):
            c._check("https://crt.sh/")
            self.assertRaises(ScopeError,c._check,"https://www.crt.sh/")
            self.assertRaises(ScopeError,c._check,"https://evil.com/")
if __name__=="__main__": unittest.main()
