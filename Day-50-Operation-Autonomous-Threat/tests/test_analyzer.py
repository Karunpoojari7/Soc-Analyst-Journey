import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from analyze_events import analyze

class DetectionTests(unittest.TestCase):
    def test_recon_burst_detected(self):
        events = [{"src":"1.1.1.1","type":"recon","target":str(i)} for i in range(5)]
        self.assertIn("RECONNAISSANCE_BURST", [a["rule_id"] for a in analyze(events)])

    def test_api_enumeration_detected(self):
        events = [{"src":"1.1.1.1","type":"api_query","target":str(i)} for i in range(5)]
        self.assertIn("API_ENUMERATION", [a["rule_id"] for a in analyze(events)])

    def test_rapid_account_creation_detected(self):
        events = [{"src":"1.1.1.1","type":"account_created","target":str(i)} for i in range(3)]
        self.assertIn("RAPID_ACCOUNT_CREATION", [a["rule_id"] for a in analyze(events)])

    def test_password_spray_pattern_detected(self):
        events = [{"src":"1.1.1.1","type":"login_failure","target":str(i)} for i in range(5)]
        self.assertIn("POSSIBLE_PASSWORD_SPRAY", [a["rule_id"] for a in analyze(events)])

    def test_artex_string_is_only_an_indicator(self):
        events = [{"src":"1.1.1.1","type":"account_created","target":"ARTEX-test","user_agent":"test"}]
        alert = analyze(events)[0]
        self.assertEqual(alert["rule_id"], "SUSPICIOUS_AGENT_INDICATOR")
        self.assertIn("not proof", alert["evidence"])

    def test_below_threshold_no_behavior_alert(self):
        events = [{"src":"1.1.1.1","type":"recon","target":"one"}]
        self.assertEqual(analyze(events), [])

if __name__ == "__main__":
    unittest.main()
