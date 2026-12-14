import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_events import analyze

class Tests(unittest.TestCase):
    def test_auth_burst(self):
        self.assertEqual(analyze([{"event_id":"1","timestamp":"t","event_type":"auth_failure","failure_count":5}])[0]["rule_id"],"AUTH_FAILURE_BURST")
    def test_untrusted_awv(self):
        self.assertEqual(analyze([{"event_id":"2","timestamp":"t","component":"AWV","source_trust":"untrusted"}])[0]["rule_id"],"UNTRUSTED_AWV_ACCESS")
    def test_upload(self):
        self.assertEqual(analyze([{"event_id":"3","timestamp":"t","event_type":"file_upload"}])[0]["rule_id"],"FILE_UPLOAD_INDICATOR")
    def test_command_indicator(self):
        self.assertEqual(analyze([{"event_id":"4","timestamp":"t","event_type":"process_audit","command_indicator":True}])[0]["rule_id"],"COMMAND_EXECUTION_INDICATOR")
    def test_benign_no_alert(self):
        self.assertEqual(analyze([{"event_id":"5","timestamp":"t","event_type":"http_request","component":"AWV","source_trust":"trusted"}]),[])
if __name__=="__main__": unittest.main()
