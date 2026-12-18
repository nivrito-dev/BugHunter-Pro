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
