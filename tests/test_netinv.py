import unittest
from core.netinv import port_issues, cloud_issues, tls_issues
class T(unittest.TestCase):
    def test_ports(self):
        i=port_issues([443,6379]); self.assertEqual(i[0][1],"info"); self.assertEqual(i[1][1],"high")
    def test_cloud(self):
        i=cloud_issues({"www.x.com":"x.github.io","old.x.com":"old.s3.amazonaws.com"},nxdomain={"old.x.com"})
        self.assertEqual([x[1] for x in i],["info","high"])
        self.assertEqual(cloud_issues({"a.x.com":"x.com"}),[])
    def test_tls(self):
        self.assertEqual(len(tls_issues({"TLSv1.2":"AES"})),1)
        self.assertEqual(tls_issues({"TLSv1.2":"A","TLSv1.3":"B"}),[])
        self.assertEqual(tls_issues({"TLSv1":"RC4","TLSv1.3":"B"})[0][1],"medium")
if __name__=="__main__": unittest.main()
