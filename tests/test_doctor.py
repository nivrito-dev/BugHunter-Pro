import unittest
from core.doctor import doctor
class T(unittest.TestCase):
    def test_d(self):
        d=doctor(); self.assertIn("Python:",d); self.assertIn("Not tested",d)
if __name__=="__main__": unittest.main()
