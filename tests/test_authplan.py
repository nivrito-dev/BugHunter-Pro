import unittest
from core.authplan import plan, matrix, CHECKS
class T(unittest.TestCase):
    def test_plan(self):
        p=plan("example.com"); self.assertEqual(len(p),len(CHECKS))
        self.assertTrue(all(x["result"].startswith("UNKNOWN") for x in p))
        self.assertIn("admin",matrix())
if __name__=="__main__": unittest.main()
class Eval(unittest.TestCase):
    def test_evaluate(self):
        from core.authplan import evaluate
        self.assertEqual(evaluate("Role change via profile","fail","is_admin=1 kaj koreche")[:2],("FAIL","critical"))
        self.assertEqual(evaluate("Horizontal access (IDOR)","pass")[0],"PASS")
        self.assertEqual(evaluate("Coupon reuse","skip")[0],"UNKNOWN")
class Classify(unittest.TestCase):
    def test_classify(self):
        from core.authplan import classify_unauth as c
        self.assertEqual(c(403)[0],"PASS")
        self.assertEqual(c(302,"/login")[0],"PASS")
        self.assertEqual(c(200,"",'<input type="password">')[0],"PASS")
        self.assertEqual(c(200,"","My Account Logout")[0],"FAIL")
        self.assertEqual(c(200,"","hello world")[0],"UNKNOWN")
class Idor(unittest.TestCase):
    def test_idor(self):
        from core.authplan import compare_access as c
        self.assertEqual(c(200,"order 123 total 500",403,"")[0],"PASS")
        self.assertEqual(c(200,"order 123 total 500 address Dhaka",200,"order 123 total 500 address Dhaka")[0],"FAIL")
        self.assertEqual(c(404,"",200,"x")[0],"UNKNOWN")
