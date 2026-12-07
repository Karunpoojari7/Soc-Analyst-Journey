import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_api_logs import analyze
class Tests(unittest.TestCase):
 def test_unauthenticated_success(self):
  self.assertIn("UNAUTHENTICATED_SUCCESS",[x["rule_id"] for x in analyze([{"source_ip":"1","authenticated":False,"status":200}])])
 def test_unauthorized_success(self):
  self.assertIn("UNAUTHORIZED_SUCCESS",[x["rule_id"] for x in analyze([{"source_ip":"1","authenticated":True,"authorized":False,"status":200}])])
 def test_privileged_action(self):
  self.assertIn("PRIVILEGED_ACTION_WITHOUT_AUTHZ",[x["rule_id"] for x in analyze([{"source_ip":"1","action":"admin_update","authorized":False,"status":403}])])
 def test_repeated_denials(self):
  self.assertIn("REPEATED_ACCESS_DENIAL",[x["rule_id"] for x in analyze([{"source_ip":"1","status":401},{"source_ip":"1","status":403}])])
 def test_normal_request(self):
  self.assertEqual(analyze([{"source_ip":"1","authenticated":True,"authorized":True,"status":200,"action":"read"}]),[])
if __name__=="__main__": unittest.main()
