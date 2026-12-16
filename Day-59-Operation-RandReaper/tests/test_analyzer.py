import importlib.util, unittest
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"scripts/analyze_events.py"
s=importlib.util.spec_from_file_location("analyzer",p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_efi_change(self): self.assertEqual(m.analyze([{"event_type":"efi_boot_file_change_attempt"}])[0]["severity"],"CRITICAL")
 def test_secure_boot_change(self): self.assertEqual(len(m.analyze([{"event_type":"secure_boot_state_change"}])),1)
 def test_wipe_indicator(self): self.assertIn("disk-wipe",m.analyze([{"event_type":"disk_wipe_behavior_indicator"}])[0]["title"])
 def test_normal_inventory_ignored(self): self.assertEqual(m.analyze([{"event_type":"firmware_inventory"}]),[])
 def test_two_alerts(self): self.assertEqual(len(m.analyze([{"event_type":"mbr_modification_attempt"},{"event_type":"unsigned_boot_component_observed"}])),2)
if __name__=="__main__": unittest.main()
