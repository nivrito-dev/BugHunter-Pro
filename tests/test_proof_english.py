import re,unittest
from core.proof import clean
BANGLA=r"\b(shudhu|porikkha|somadhan|bhull|somoy|laglo|osommpurno|chalao|batill|hoise|ache|nai|pawa|khola|thik|dekho|kore|hobe|jabe|sob|kono|abar|shuru|shesh|gor|ager)\b"
class ProofEnglish(unittest.TestCase):
    def test_screenshot_lines(self):
        lines=["Bhull number","1. Shudhu porikkhar report","2. Porikkhar report o somadhan",
               "Somoy laglo: 0.9s","Enter dile menu...","Report Dekho",
               "[-] Subdomain pawa jay nai","[+] DNSSEC ON (DNSKEY ache)",
               "Osommpurno kono scan nai, sob complete","Performance data nai, age scan chalao"]
        out=" ".join(clean(lines))
        self.assertIsNone(re.search(BANGLA,out,re.I),out)
        self.assertIn("Test report only",out); self.assertIn("Wrong number",out)
if __name__=="__main__": unittest.main()
