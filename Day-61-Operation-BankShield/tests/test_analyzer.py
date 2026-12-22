import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from analyze_events import analyze

class TestBankShield(unittest.TestCase):
    def setUp(self):
        self.events=[
          {"event_id":"1","timestamp":"2026-12-22T09:00:00Z","source_account":"A","beneficiary":"X","amount_inr":1500000,"otp_status":"verified","maker_id":"m1","checker_id":"c1","approval_status":"approved"},
          {"event_id":"2","timestamp":"2026-12-22T09:03:00Z","source_account":"A","beneficiary":"Y","amount_inr":10000,"otp_status":"bypassed","maker_id":"m1","checker_id":"m1","approval_status":"approved"},
          {"event_id":"3","timestamp":"2026-12-22T09:05:00Z","source_account":"A","beneficiary":"Z","amount_inr":10000,"otp_status":"verified","maker_id":"m1","checker_id":"c2","approval_status":"approved"}]
    def test_high_value(self): self.assertIn("HIGH_VALUE_TRANSFER",{a["rule"] for a in analyze(self.events)})
    def test_otp(self): self.assertIn("OTP_CONTROL_ANOMALY",{a["rule"] for a in analyze(self.events)})
    def test_maker_checker(self): self.assertIn("MAKER_CHECKER_SEPARATION",{a["rule"] for a in analyze(self.events)})
    def test_burst(self): self.assertIn("RAPID_TRANSFER_BURST",{a["rule"] for a in analyze(self.events)})
    def test_fanout(self): self.assertIn("BENEFICIARY_FAN_OUT",{a["rule"] for a in analyze(self.events)})

if __name__=="__main__": unittest.main()
