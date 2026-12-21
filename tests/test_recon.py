import unittest, tempfile, os
from core.recon import parse_doh, asn_query_name, parse_asn, inventory, compare, save_history
class T(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_doh({"Answer":[{"data":"1.2.3.4"},{"data":"1.2.3.4"}]},"A"),["1.2.3.4"])
        self.assertEqual(parse_doh(None,"A"),[])
    def test_asn(self):
        self.assertEqual(asn_query_name("1.2.3.4"),"4.3.2.1.origin.asn.cymru.com")
        self.assertIsNone(asn_query_name("::1"))
        self.assertEqual(parse_asn("13335 | 1.1.1.0/24 | US | arin | x")["asn"],"AS13335")
        self.assertIsNone(parse_asn("junk"))
    def test_inventory_compare_history(self):
        data={("example.com","A"):[{"data":"1.2.3.4"}],("example.com","MX"):[{"data":"10 mail.example.com."}],
              ("4.3.2.1.origin.asn.cymru.com","TXT"):[{"data":'"13335 | 1.2.3.0/24 | US | arin | x"'}]}
        fetch=lambda n,t: {"Answer":data.get((n,t),[])}
        inv=inventory("example.com",fetch)
        self.assertEqual(inv["records"]["A"],["1.2.3.4"])
        self.assertEqual(inv["asn"]["1.2.3.4"]["asn"],"AS13335")
        inv2=dict(inv); inv2["records"]=dict(inv["records"],A=["5.6.7.8"])
        d=compare(inv,inv2); self.assertIn("A 5.6.7.8",d["added"]); self.assertIn("A 1.2.3.4",d["removed"])
        with tempfile.TemporaryDirectory() as td:
            p,d1=save_history(inv,td); self.assertEqual(d1["added"],[])
            p,d2=save_history(inv2,td); self.assertTrue(d2["added"])
if __name__=="__main__": unittest.main()
