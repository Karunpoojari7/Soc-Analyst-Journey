import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AgentWatchTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        subprocess.run(
            [sys.executable, "scripts/generate_logs.py"],
            cwd=ROOT,
            check=True
        )

        subprocess.run(
            [sys.executable, "scripts/detect_threats.py"],
            cwd=ROOT,
            check=True
        )

        cls.alerts = json.loads(
            (ROOT / "output/detection_alerts.json").read_text()
        )

    def test_expected_alert_count(self):
        self.assertEqual(len(self.alerts), 6)

    def test_all_expected_rules_detected(self):
        rules = {alert["rule_id"] for alert in self.alerts}

        self.assertEqual(
            rules,
            {"AGW-001", "AGW-002", "AGW-003", "AGW-004", "AGW-005"}
        )

    def test_critical_alerts_exist(self):
        critical = [
            alert for alert in self.alerts
            if alert["severity"] == "CRITICAL"
        ]

        self.assertEqual(len(critical), 2)

    def test_alerts_are_labeled_synthetic(self):
        for alert in self.alerts:
            self.assertEqual(alert["dataset"], "synthetic")

    def test_alerts_have_explanations(self):
        for alert in self.alerts:
            self.assertTrue(alert["explanation"].strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)
