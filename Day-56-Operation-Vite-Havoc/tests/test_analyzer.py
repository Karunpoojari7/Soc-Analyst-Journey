import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_vite_events import analyze
class Tests(unittest.TestCase):
 def test_baseline(self): self.assertEqual(analyze({"id":"T"})["severity"],"INFO")
 def test_exposed_dev_server(self): self.assertEqual(analyze({"event":"vite_dev_server_exposed","network_exposed":True})["severity"],"MEDIUM")
 def test_node_curl_loader(self): self.assertEqual(analyze({"process":"node.exe","child":"curl.exe","download":"cellbudget.exe"})["severity"],"CRITICAL")
 def test_beacon(self): self.assertEqual(analyze({"c2":"kubernetes_api_lookalike"})["severity"],"HIGH")
 def test_hollowing(self): self.assertEqual(analyze({"injection":True})["severity"],"CRITICAL")
if __name__=="__main__": unittest.main()
