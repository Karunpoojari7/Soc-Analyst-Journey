import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))

from detect_tzrat_behaviour import detect


class TZRatDetectionRegressionTests(unittest.TestCase):

    def test_unknown_accessibility_service(self):
        event = {
            "event_id": "T1",
            "device_id": "TEST",
            "event_type": "accessibility_service_enabled",
            "package_trusted": False
        }
        self.assertIn("TZR-001", [a["rule_id"] for a in detect([event])])

    def test_unknown_adb_pairing(self):
        event = {
            "event_id": "T2",
            "device_id": "TEST",
            "event_type": "adb_pairing",
            "peer_trusted": False
        }
        self.assertIn("TZR-003", [a["rule_id"] for a in detect([event])])

    def test_suspicious_screen_stream(self):
        event = {
            "event_id": "T3",
            "device_id": "TEST",
            "event_type": "screen_stream_process",
            "process": "scrcpy",
            "initiator": "unknown"
        }
        self.assertIn("TZR-005", [a["rule_id"] for a in detect([event])])

    def test_normal_accessibility_service_not_flagged(self):
        event = {
            "event_id": "T4",
            "device_id": "TEST",
            "event_type": "accessibility_service_enabled",
            "package_trusted": True
        }
        self.assertEqual(detect([event]), [])

    def test_uninstall_interference(self):
        event = {
            "event_id": "T5",
            "device_id": "TEST",
            "event_type": "uninstall_interference",
            "blocked": True
        }
        self.assertIn("TZR-006", [a["rule_id"] for a in detect([event])])


if __name__ == "__main__":
    unittest.main(verbosity=2)
