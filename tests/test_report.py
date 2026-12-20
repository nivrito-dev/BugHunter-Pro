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
            data = json.load(open(j))
            self.assertEqual(data["summary"]["medium"], 1)
            self.assertIn("Missing CSP", open(m).read())
            self.assertIn("Missing CSP", open(m.replace("/my/","/client/")[:-3]+"_client.html").read())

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
            data = json.load(open(j))
            self.assertEqual([c["status"] for c in data["checks"]], ["PASS", "UNKNOWN"])
            self.assertIn("Checks Performed", open(m).read())
            self.assertIn("Checks Performed", open(m.replace("/my/","/client/")[:-3] + "_client.html").read())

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
