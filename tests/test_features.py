import unittest
from core.features import waf_fingerprint, diff_reports, brute_subdomains, capture_screenshot
class T(unittest.TestCase):
 def test_waf_cf(self): self.assertEqual(waf_fingerprint({"CF-Ray":"x","Server":"cloudflare"})[0][0],"Cloudflare")
 def test_waf_none(self): self.assertEqual(waf_fingerprint({"Server":"nginx"}),[])
 def test_diff(self):
  o={"target":"a.com","risk_score":80,"findings":[{"title":"X","severity":"low"},{"title":"Y","severity":"high"}]}
  n={"target":"a.com","risk_score":90,"findings":[{"title":"X","severity":"low"},{"title":"Z","severity":"medium"}]}
  d=diff_reports(o,n); self.assertEqual([f["title"] for f in d["added"]],["Z"]); self.assertEqual([f["title"] for f in d["removed"]],["Y"]); self.assertEqual(d["unchanged"],1)
 def test_diff_unknown_not_fixed(self):
  o={"target":"a.com","findings":[{"title":"Y","severity":"high"}]}
  n={"target":"a.com","findings":[],"checks":[{"name":"Headers","status":"UNKNOWN"}]}
  d=diff_reports(o,n); self.assertEqual(d["removed"],[]); self.assertEqual([f["title"] for f in d["unverified"]],["Y"])
 def test_diff_target_mismatch(self): self.assertRaises(ValueError, diff_reports, {"target":"a.com"}, {"target":"b.com"})
 def test_brute_scope(self):
  found,wild=brute_subdomains("example.com", resolver=lambda h: "1.2.3.4" if h.startswith("www.") else (_ for _ in ()).throw(OSError()), words=["www","evil.com/x","api"])
  self.assertEqual(found,["www.example.com"]); self.assertFalse(wild)
 def test_brute_wildcard(self):
  found,wild=brute_subdomains("example.com", resolver=lambda h:"1.2.3.4", words=["www"]); self.assertTrue(wild); self.assertEqual(found,[])
if __name__=="__main__": unittest.main()
