import unittest
from core.compare import compare, render
class T(unittest.TestCase):
    def test_c(self):
        o={"risk_score":70,"findings":[{"title":"Missing HSTS","severity":"medium"},{"title":"Old","severity":"low"}]}
        n={"risk_score":93,"findings":[{"title":"Missing HSTS","severity":"medium"}]}
        c=compare(o,n); self.assertEqual(len(c["fixed"]),1); self.assertEqual(len(c["still"]),1)
        self.assertIn("70 -> 93",render(c))
if __name__=="__main__": unittest.main()
