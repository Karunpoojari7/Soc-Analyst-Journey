import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))

from detect_tzrat_behaviour import detect
from correlate_events import correlate


class TZRatDetectionTests(unittest.TestCase):

    def test_untrusted_accessibility_service(self):
        events = [{
            "event_id": "TEST-001",
            "device_id": "TEST-DEVICE",
            "event_type": "accessibility_service_enabled",
            "package_trusted": False,
            "source": "synthetic"
        }]
        alerts = detect(events)
        self.assertIn("TZR-001", [a["rule_id"] for a in alerts])

    def test_unknown_wireless_debugging(self):
        events = [{
            "event_id": "TEST-002",
            "device_id": "TEST-DEVICE",
            "event_type": "wireless_debugging_enabled",
            "initiator": "unknown",
            "source": "synthetic"
        }]
        alerts = detect(events)
        self.assertIn("TZR-002", [a["rule_id"] for a in alerts])

    def test_unknown_adb_pairing(self):
        events = [{
            "event_id": "TEST-003",
            "device_id": "TEST-DEVICE",
            "event_type": "adb_pairing",
            "peer_trusted": False,
            "source": "synthetic"
        }]
        alerts = detect(events)
        self.assertIn("TZR-003", [a["rule_id"] for a in alerts])

    def test_normal_play_protect_event_not_flagged(self):
        events = [{
            "event_id": "TEST-004",
            "device_id": "TEST-DEVICE",
            "event_type": "play_protect_scan",
            "status": "completed",
            "source": "synthetic"
        }]
        self.assertEqual(detect(events), [])

    def test_correlation_of_multiple_alerts(self):
        alerts = [
            {
                "rule_id": f"TZR-00{i}",
                "event_id": f"TEST-{i}",
                "device_id": "TEST-DEVICE",
                "timestamp": f"2026-12-02T09:0{i}:00Z"
            }
            for i in range(1, 4)
        ]
        incidents = correlate(alerts)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 3)

    def test_insufficient_alerts_do_not_correlate(self):
        alerts = [
            {
                "rule_id": "TZR-001",
                "event_id": "TEST-1",
                "device_id": "TEST-DEVICE",
                "timestamp": "2026-12-02T09:00:00Z"
            },
            {
                "rule_id": "TZR-002",
                "event_id": "TEST-2",
                "device_id": "TEST-DEVICE",
                "timestamp": "2026-12-02T09:02:00Z"
            }
        ]
        self.assertEqual(correlate(alerts), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
