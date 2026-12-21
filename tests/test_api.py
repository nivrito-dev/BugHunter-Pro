import unittest
from core.api import parse_openapi, openapi_issues, oidc_issues
SPEC={"openapi":"3.0.0","info":{"title":"T"},"servers":[{"url":"http://api.example.com"}],
 "paths":{"/users":{"get":{"parameters":[{}]},"post":{}},
          "/admin/export":{"delete":{"security":[{"bearer":[]}],"deprecated":True}},
          "/public":{"get":{"security":[]}}}}
class T(unittest.TestCase):
    def test_parse(self):
        inv=parse_openapi(SPEC); self.assertEqual(len(inv["endpoints"]),4)
        self.assertTrue([e for e in inv["endpoints"] if e["path"]=="/admin/export"][0]["auth"])
        self.assertIsNone(parse_openapi({"x":1})); self.assertIsNone(parse_openapi("no"))
    def test_issues(self):
        titles=[t for t,_,_ in openapi_issues(parse_openapi(SPEC))]
        self.assertIn("OpenAPI server over plain HTTP",titles)
        self.assertIn("Unauthenticated mutating API operations",titles)
        self.assertIn("Sensitive API paths without declared auth",titles)
        self.assertIn("Deprecated API operations still documented",titles)
    def test_swagger2_global_sec(self):
        inv=parse_openapi({"swagger":"2.0","host":"a.com","security":[{"k":[]}],
                           "paths":{"/x":{"post":{}}}})
        self.assertTrue(inv["endpoints"][0]["auth"]); self.assertEqual(openapi_issues(inv),[])
    def test_oidc(self):
        t=[x[0] for x in oidc_issues({"issuer":"http://i.com","grant_types_supported":["implicit","password"],
                                      "id_token_signing_alg_values_supported":["none"]})]
        self.assertEqual(len(t),4); self.assertEqual(oidc_issues({}),[])
if __name__=="__main__": unittest.main()
