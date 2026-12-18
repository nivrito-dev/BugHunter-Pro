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
            self.assertIn("Missing CSP", open(m.replace(".md", ".html")).read())

if __name__ == "__main__":
    unittest.main()

class TestFindingModel(unittest.TestCase):
    def test_id_cwe_status(self):
        r = Report("example.com")
        f = r.add("Missing CSP header", "medium", "no header")
        self.assertEqual(f.finding_id, "BH-001")
        self.assertEqual(f.cwe, "CWE-693")
        self.assertEqual(f.status, "FAIL")
