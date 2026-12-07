import unittest

from scripts.detect_ot_threats import detect_event, run_detection
from scripts.correlate_ot_incidents import correlate

def event(event_id, event_type, **fields):
    return {
        "event_id": event_id,
        "timestamp": "2026-12-03T09:00:00Z",
        "event_type": event_type,
        "asset_id": "TEST-ASSET",
        **fields
    }

class OTDetectionTests(unittest.TestCase):

    def test_unapproved_remote_connection(self):
        alerts = detect_event(event(
            "T1", "remote_connection", approved=False
        ))
        self.assertEqual([a["rule_id"] for a in alerts], ["OT-001"])

    def test_login_outside_maintenance_window(self):
        alerts = detect_event(event(
            "T2", "engineering_login", maintenance_window=False
        ))
        self.assertEqual([a["rule_id"] for a in alerts], ["OT-002"])

    def test_unauthorized_plc_logic_change(self):
        alerts = detect_event(event(
            "T3", "plc_project_change", change_authorized=False
        ))
        self.assertEqual([a["rule_id"] for a in alerts], ["OT-003"])
        self.assertEqual(alerts[0]["severity"], "CRITICAL")

    def test_unauthorized_hmi_value_change(self):
        alerts = detect_event(event(
            "T4", "hmi_value_change", change_authorized=False
        ))
        self.assertEqual([a["rule_id"] for a in alerts], ["OT-004"])

    def test_approved_remote_connection_is_not_alerted(self):
        alerts = detect_event(event(
            "T5", "remote_connection", approved=True
        ))
        self.assertEqual(alerts, [])

    def test_three_or_more_alerts_create_incident(self):
        alerts = [
            {"event_id": "T1", "asset_id": "PLC-1"},
            {"event_id": "T2", "asset_id": "ENG-1"},
            {"event_id": "T3", "asset_id": "PLC-1"}
        ]
        incidents = correlate(alerts)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["severity"], "CRITICAL")

    def test_fewer_than_three_alerts_do_not_create_incident(self):
        alerts = [
            {"event_id": "T1", "asset_id": "PLC-1"},
            {"event_id": "T2", "asset_id": "ENG-1"}
        ]
        self.assertEqual(correlate(alerts), [])

if __name__ == "__main__":
    unittest.main()
