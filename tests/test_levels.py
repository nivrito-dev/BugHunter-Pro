import unittest
from core.levels import normalize, explain
class T(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(normalize("BEGINNER"),"beginner"); self.assertEqual(normalize("x"),"advanced")
        self.assertIn("UNKNOWN",explain("beginner",{}, {})[2])
if __name__=="__main__": unittest.main()
