import re,unittest
from core.report import Report
class ClientEnglish(unittest.TestCase):
    def test_evidence_and_checks_english(self):
        r=Report("example.com")
        f=r.add("No rate-limit headers","low","X-RateLimit header nai","429 + Retry-After dao","medium")
        r.add_check("CSRF","UNKNOWN","homepage e POST form nai; abar check koro")
        out=f.evidence+" "+f.recommendation+" "+r.checks[0]["detail"]
        self.assertIsNone(re.search(r"\b(nai|ache|koro|dao|pawa|thik|lagbe)\b",out),out)
if __name__=="__main__": unittest.main()
