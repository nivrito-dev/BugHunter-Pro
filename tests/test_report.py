import unittest, tempfile, os, json
from core.report import Report, Finding

class TestReport(unittest.TestCase):
    def test_bad_severity(self):
        with self.assertRaises(ValueError):
            Finding("x", "urgent", "example.com")
    def test_save(self):
        r = Report("example.com")
        r.add("Missing CSP", "medium", "absent", "Add CSP")
        with tempfile.TemporaryDirectory() as td:
            j, m = r.save(td)
            data = json.load(open(j,encoding='utf-8'))
            self.assertEqual(data["summary"]["medium"], 1)
            self.assertIn("Missing CSP", open(m,encoding='utf-8').read())
            self.assertIn("Missing CSP", open(os.path.join(os.path.dirname(os.path.dirname(m)),"client",os.path.basename(m)[:-3]+"_client.html"),encoding="utf-8").read())

if __name__ == "__main__":
    unittest.main()

class TestFindingModel(unittest.TestCase):
    def test_id_cwe_status(self):
        r = Report("example.com")
        f = r.add("Missing CSP header", "medium", "no header")
        self.assertEqual(f.finding_id, "BH-001")
        self.assertEqual(f.cwe, "CWE-693")
        self.assertEqual(f.status, "FAIL")

class TestChecks(unittest.TestCase):
    def test_checks_in_outputs(self):
        r = Report("example.com")
        r.add_check("04 Security Headers", "PASS", "0 finding(s)")
        r.add_check("07 Broken Access Control", "UNKNOWN", "0 finding(s), 1 incomplete")
        with tempfile.TemporaryDirectory() as d:
            j, m = r.save(d)
            data = json.load(open(j,encoding='utf-8'))
            self.assertEqual([c["status"] for c in data["checks"]], ["PASS", "UNKNOWN"])
            self.assertIn("Checks Performed", open(m,encoding='utf-8').read())
            self.assertIn("Checks Performed", open(os.path.join(os.path.dirname(os.path.dirname(m)),"client",os.path.basename(m)[:-3]+"_client.html"),encoding="utf-8").read())

class TestEvidenceAndScore(unittest.TestCase):
    def test_no_evidence_is_unknown_low(self):
        r = Report("example.com"); f = r.add("Maybe issue", "high", "", "fix")
        self.assertEqual((f.status, f.confidence), ("UNKNOWN", "low"))
    def test_low_confidence_weighs_less(self):
        a = Report("x.com"); a.add("A", "high", "ev", "fix", confidence="high")
        b = Report("x.com"); b.add("A", "high", "ev", "fix", confidence="low")
        self.assertLess(a.score()[0], b.score()[0])
    def test_incomplete_caps_grade(self):
        r = Report("x.com"); r.add_check("07 Broken Access", "UNKNOWN", "")
        self.assertLessEqual(r.score()[0], 89)

class TestPhase2Model(unittest.TestCase):
    def test_redaction(self):
        from core.report import Finding
        f = Finding("Secret in JS", "high", "example.com",
                    "key AKIA1234567890ABCDEF token=abc123secret Bearer abcdefghijklmnop")
        self.assertNotIn("AKIA1234567890ABCDEF", f.evidence)
        self.assertNotIn("abc123secret", f.evidence)
        self.assertIn("[REDACTED]", f.evidence)
    def test_redaction_more(self):
        from core.report import redact
        cases=["mysql://root:s3cr3tpw@db.example.com/app","Authorization: Basic dXNlcjpwYXNz",
               "Cookie: session=abc123xyz; theme=dark","github_pat_11ABCDEFG0aBcDeFgHiJkL",
               "sk-proj1234567890abcdefghij","eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
               "-----BEGIN RSA PRIVATE KEY-----"]
        for c in cases:
            out=redact("x "+c+" y"); self.assertIn("[REDACTED]",out,c)
        self.assertNotIn("s3cr3tpw",redact(cases[0])); self.assertNotIn("abc123xyz",redact(cases[2]))
    def test_redaction_truncated_private_key(self):
        from core.report import redact
        trunc = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgSECRETLINE\nmoreSECRETbody"
        out = redact(trunc)
        self.assertNotIn("MIIEvQIBADANBgSECRETLINE", out)
        self.assertNotIn("moreSECRETbody", out)
        same_line = redact("-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgSECRET")
        self.assertNotIn("MIIEvQIBADANBgSECRET", same_line)
    def test_classification_lifecycle_stable(self):
        from core.report import Finding
        a = Finding("Missing CSP", "medium", "example.com", "no header", confidence="high")
        b = Finding("Missing CSP", "medium", "example.com", "no header", confidence="high")
        self.assertEqual(a.classification, "confirmed")
        self.assertEqual(a.lifecycle, "New")
        self.assertEqual(a.stable_key, b.stable_key)
        self.assertTrue(a.retest)
        i = Finding("Open port 443", "info", "example.com", "443 open")
        self.assertEqual(i.classification, "informational")
        s = Finding("Maybe XSS", "medium", "example.com", "reflected", confidence="low")
        self.assertEqual(s.classification, "suspected")
    def test_bad_lifecycle(self):
        from core.report import Finding
        with self.assertRaises(ValueError):
            Finding("X", "low", "example.com", "e", lifecycle="Done-ish")
class Coverage(unittest.TestCase):
    def test_coverage(self):
        from core.report import Report
        r=Report("example.com"); r.add("Missing HSTS","medium","no header","add")
        r.add_check("Auth","UNKNOWN")
        c=r.coverage(); self.assertEqual(c["checks"]["UNKNOWN"],1)
        self.assertIn("not zero risk",c["note"]); self.assertLessEqual(r.score()[0],89)
