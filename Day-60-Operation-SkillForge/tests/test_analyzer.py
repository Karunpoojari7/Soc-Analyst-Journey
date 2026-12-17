import importlib.util, unittest
from pathlib import Path
p = Path(__file__).resolve().parents[1] / "scripts" / "analyze_events.py"
spec = importlib.util.spec_from_file_location("skillforge_analyzer", p)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
class AnalyzerTests(unittest.TestCase):
    def test_failed_logins_alert(self): self.assertEqual(module.analyze([{"id":"1","type":"repeated_failed_logins"}])[0]["severity"], "HIGH")
    def test_powershell_alert(self): self.assertEqual(len(module.analyze([{"id":"2","type":"suspicious_powershell"}])), 1)
    def test_outbound_anomaly_alert(self): self.assertEqual(module.analyze([{"id":"3","type":"outbound_connection_anomaly"}])[0]["severity"], "MEDIUM")
    def test_normal_login_ignored(self): self.assertEqual(module.analyze([{"id":"4","type":"successful_login"}]), [])
    def test_approved_update_ignored(self): self.assertEqual(module.analyze([{"id":"5","type":"approved_software_update"}]), [])
if __name__ == "__main__": unittest.main()
