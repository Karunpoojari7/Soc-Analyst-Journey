import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_itsm_events import analyze
class Tests(unittest.TestCase):
 def test_baseline(self): self.assertEqual(analyze({"id":"T"})["severity"],"INFO")
 def test_deserialization_post(self): self.assertEqual(analyze({"type":"http_post","deserialization":True,"unauthenticated":True})["severity"],"HIGH")
 def test_child_process(self): self.assertIn("SUSPICIOUS_ITSM_CHILD_PROCESS",analyze({"parent":"IvantiITSM","child":"powershell.exe"})["signals"])
 def test_child_and_egress_critical(self): self.assertEqual(analyze({"parent":"IvantiITSM","child":"cmd.exe","egress":"unknown_external"})["severity"],"CRITICAL")
 def test_patch_missing(self): self.assertIn("PATCH_MISSING",analyze({"patch":"missing"})["signals"])
if __name__=="__main__": unittest.main()
