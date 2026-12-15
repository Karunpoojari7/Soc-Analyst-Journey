import importlib.util
import unittest
from pathlib import Path
p = Path(__file__).resolve().parents[1]/"scripts/analyze_events.py"
spec = importlib.util.spec_from_file_location("analyzer", p)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class Tests(unittest.TestCase):
    def event(self, **kw):
        x = {"event_id":"T","connector_type":"Internet","connector_name":"Direct",
             "route":"direct_inbound","spf":"pass","dkim":"pass","dmarc":"pass",
             "visible_from_domain":"brand.test","envelope_from_domain":"brand.test"}
        x.update(kw)
        return x
    def test_unknown_onprem_external_relay_escalates(self):
        x = self.event(connector_type="OnPremises", connector_name="Unknown-Relay",
                       route="unusual_external_relay", dkim="none")
        self.assertEqual(mod.analyze(x)["decision"], "ESCALATE_FOR_REVIEW")
    def test_documented_hybrid_route_no_rule_match(self):
        x = self.event(connector_type="OnPremises", connector_name="Approved-Hybrid",
                       route="known_internal_hybrid_route")
        self.assertEqual(mod.analyze(x)["decision"], "NO_RULE_MATCH_REVIEW_CONTEXT")
    def test_sender_domain_mismatch_escalates(self):
        x = self.event(envelope_from_domain="mailer.test")
        self.assertEqual(mod.analyze(x)["decision"], "ESCALATE_FOR_REVIEW")
    def test_no_match_is_not_called_safe(self):
        x = self.event()
        self.assertIn("not a safety verdict", mod.analyze(x)["reasons"][0])

if __name__ == "__main__":
    unittest.main()
