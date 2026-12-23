import os,unittest
os.environ["BH_HMAC_KEY"]="test-key"
from core.secrets import fingerprint,mask,classify,CONFIRMED,POTENTIAL
from core.parsers import secret_scan
SYN="AKIA"+"A"*16  # synthetic, not a real key
class T(unittest.TestCase):
 def test_mask_hides_secret(self):
  self.assertNotIn(SYN,mask(SYN)); self.assertIn("fp:",mask(SYN))
 def test_fingerprint_stable_and_keyed(self):
  self.assertEqual(fingerprint(SYN),fingerprint(SYN))
  self.assertNotEqual(fingerprint(SYN),fingerprint(SYN+"x"))
 def test_scan_no_leak(self):
  out=secret_scan("key="+SYN)
  self.assertTrue(out)
  for t,sev,ev in out: self.assertNotIn(SYN,t+ev)
 def test_states(self):
  self.assertEqual(classify("AWS Access Key"),CONFIRMED)
  self.assertEqual(classify("Generic API Key"),POTENTIAL)
if __name__=="__main__": unittest.main()
