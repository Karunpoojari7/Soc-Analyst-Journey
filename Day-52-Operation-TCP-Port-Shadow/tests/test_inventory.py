import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from assess_kernel_inventory import version_status, assess
class Tests(unittest.TestCase):
    def test_below_fixed(self): self.assertEqual(version_status("6.12.120"),"BELOW_FIXED_RELEASE")
    def test_fixed(self): self.assertEqual(version_status("6.12.121"),"FIXED")
    def test_other_branch(self): self.assertEqual(version_status("6.6.163"),"BELOW_FIXED_RELEASE")
    def test_vendor_review(self):
        h={"kernel":"5.15.0-vendor1","listener":"0.0.0.0:80","shared_local_users":True,"vendor_advisory_checked":False}
        self.assertEqual(assess(h)["risk_triage"],"VERIFY_WITH_VENDOR")
    def test_priority(self):
        h={"kernel":"6.12.120","listener":"0.0.0.0:8080","shared_local_users":True}
        self.assertEqual(assess(h)["risk_triage"],"PRIORITIZE_REVIEW")
if __name__=="__main__": unittest.main()
