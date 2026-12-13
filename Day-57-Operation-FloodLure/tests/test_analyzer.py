import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_events import analyze
class FloodLureTests(unittest.TestCase):
 def test_clean(self): self.assertEqual(analyze({"id":"T"})["severity"],"INFO")
 def test_lure(self): self.assertEqual(analyze({"theme":"urgent_flood_casualty_request"})["severity"],"MEDIUM")
 def test_nested_archive(self): self.assertIn("NESTED_ARCHIVE_CHAIN",analyze({"archive":"tar_gz_to_zip"})["signals"])
 def test_loader(self): self.assertEqual(analyze({"execution":"headache_loader"})["severity"],"HIGH")
 def test_sliver(self): self.assertEqual(analyze({"execution":"sliver_indicator","beacon":True})["severity"],"CRITICAL")
if __name__=="__main__": unittest.main()
