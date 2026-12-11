import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_pan_os_events import analyze
class Tests(unittest.TestCase):
 def test_baseline(self): self.assertEqual(analyze({"id":"T"})["severity"],"INFO")
 def test_invalid_signature(self): self.assertIn("SAML_SIGNATURE_VALIDATION_FAILURE",analyze({"kind":"saml_auth","signature":"invalid"})["signals"])
 def test_unverified_internal_request_critical(self): self.assertEqual(analyze({"kind":"saml_auth","signature":"unverified","internal_request":True})["severity"],"CRITICAL")
 def test_reboot_high(self): self.assertEqual(analyze({"reboot":True})["severity"],"HIGH")
 def test_valid_auth_baseline(self): self.assertEqual(analyze({"kind":"saml_auth","signature":"valid","admin_access":True})["severity"],"INFO")
if __name__=="__main__": unittest.main()
