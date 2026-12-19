import unittest
from core.tls import proto_issues, cert_issues, host_matches
from core.parsers import tls_issues

class TestTls(unittest.TestCase):
    def test_proto(self):
        self.assertEqual(len(proto_issues("TLSv1.1")),1)
        self.assertEqual(proto_issues("TLSv1.3"),[])
    def test_wildcard(self):
        c={"subjectAltName":[("DNS","*.example.com")]}
        self.assertTrue(host_matches(c,"a.example.com"))
        self.assertFalse(host_matches(c,"a.b.example.com"))
    def test_mismatch(self):
        c={"subjectAltName":[("DNS","other.com")],"subject":((("commonName","a"),),),"issuer":((("commonName","b"),),)}
        self.assertEqual(cert_issues(c,"example.com")[0][1],"high")
    def test_cipher(self):
        self.assertEqual(len(tls_issues("TLSv1.2","RC4-SHA")),1)
        self.assertEqual(tls_issues("TLSv1.3","TLS_AES_256_GCM_SHA384"),[])
