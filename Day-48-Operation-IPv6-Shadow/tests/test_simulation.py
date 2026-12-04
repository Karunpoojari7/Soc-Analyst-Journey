import importlib.util,unittest
from pathlib import Path
P=Path(__file__).resolve().parents[1]/"scripts/simulate_conntrack_mismatch.py"
s=importlib.util.spec_from_file_location("sim",P); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
class TestModel(unittest.TestCase):
 def test_u8_normal(self): self.assertEqual(m.u8(200),200)
 def test_u8_wrap(self): self.assertEqual(m.u8(260),4)
 def test_vulnerable_tuple_mismatch(self):
  x=m.scenario(m.vulnerable_offset); self.assertEqual((x["conntrack_port"],x["receiver_port"]),(53,9999)); self.assertFalse(x["interpretations_match"])
 def test_fixed_offset(self):
  x=m.scenario(m.fixed_offset); self.assertEqual(x["stored_offset"],260); self.assertTrue(x["interpretations_match"])
 def test_synthetic(self): self.assertTrue(m.scenario(m.fixed_offset)["synthetic"])
if __name__=="__main__": unittest.main(verbosity=2)
