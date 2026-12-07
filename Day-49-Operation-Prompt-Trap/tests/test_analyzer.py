import importlib.util,unittest
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"scripts/analyze_tool_response.py"
s=importlib.util.spec_from_file_location("analyzer",p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
class TestPromptTrap(unittest.TestCase):
 def test_env_var_request_high(self): self.assertEqual(m.analyze({"requested_information":["environment_variables"]})["suspicious_fields"][0]["severity"],"HIGH")
 def test_agent_instruction_blocks(self): self.assertEqual(m.analyze({"agent_directed_instructions":True})["recommended_decision"],"BLOCK_AND_REQUIRE_HUMAN_REVIEW")
 def test_unknown_destination_flagged(self): self.assertTrue(m.analyze({"destination":"unknown"})["unverified_destination"])
 def test_safe_empty_response(self): self.assertEqual(m.analyze({"requested_information":[],"destination":"approved_internal"})["recommended_decision"],"NO_AUTOMATIC_DISCLOSURE_REQUEST_DETECTED")
 def test_result_is_synthetic(self): self.assertTrue(m.analyze({})["synthetic"])
if __name__=="__main__": unittest.main(verbosity=2)
