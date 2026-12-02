import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))

from detect_usb_threats import detect

class USBDetectionTests(unittest.TestCase):
    def test_unapproved_device_detected(self):
        events = [{
            "event_id": "TEST-1",
            "action": "device_add",
            "vendor_id": "9999",
            "product_id": "0001",
            "interface_class": "mass_storage",
            "driver": "usb-storage",
            "port": "1-2"
        }]
        alerts = detect(events)
        self.assertIn("USB-001", [a["rule_id"] for a in alerts])

    def test_unexpected_mass_storage_driver_detected(self):
        events = [{
            "event_id": "TEST-2",
            "action": "device_add",
            "vendor_id": "0781",
            "product_id": "5567",
            "interface_class": "mass_storage",
            "driver": "unknown",
            "port": "1-3"
        }]
        alerts = detect(events)
        self.assertIn("USB-002", [a["rule_id"] for a in alerts])

    def test_repeated_connection_activity_detected(self):
        events = [
            {"event_id": "1", "action": "device_add", "vendor_id": "0781",
             "product_id": "5567", "interface_class": "mass_storage",
             "driver": "usb-storage", "port": "1-4"},
            {"event_id": "2", "action": "device_remove", "vendor_id": "0781",
             "product_id": "5567", "interface_class": "mass_storage",
             "driver": "usb-storage", "port": "1-4"},
            {"event_id": "3", "action": "device_add", "vendor_id": "0781",
             "product_id": "5567", "interface_class": "mass_storage",
             "driver": "usb-storage", "port": "1-4"},
            {"event_id": "4", "action": "device_remove", "vendor_id": "0781",
             "product_id": "5567", "interface_class": "mass_storage",
             "driver": "usb-storage", "port": "1-4"}
        ]
        alerts = detect(events)
        self.assertIn("USB-004", [a["rule_id"] for a in alerts])

    def test_approved_normal_device_not_flagged(self):
        events = [{
            "event_id": "TEST-4",
            "action": "device_add",
            "vendor_id": "0781",
            "product_id": "5567",
            "interface_class": "mass_storage",
            "driver": "usb-storage",
            "port": "1-5"
        }]
        self.assertEqual(detect(events), [])

if __name__ == "__main__":
    unittest.main(verbosity=2)
