import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_iis_events import analyze_event
class Tests(unittest.TestCase):
 def test_clean_info(self): self.assertEqual(analyze_event({"path_length":100})["severity"],"INFO")
 def test_long_path(self): self.assertIn("UNUSUALLY_LONG_URL_PATH",analyze_event({"path_length":1800})["indicators"])
 def test_multiple_signals_high(self): self.assertEqual(analyze_event({"path_length":1800,"path_traversal_pattern":True,"cookieless_session_marker":True})["severity"],"HIGH")
 def test_worker_child_critical(self): self.assertEqual(analyze_event({"w3wp_child_process":"cmd.exe","encoded_unicode_marker":True})["severity"],"CRITICAL")
 def test_single_signal_not_critical(self): self.assertNotEqual(analyze_event({"path_length":1800})["severity"],"CRITICAL")
if __name__=="__main__": unittest.main()
