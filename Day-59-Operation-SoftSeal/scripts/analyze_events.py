#!/usr/bin/env python3
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def analyze(e):
    reasons = []
    route = e.get("route", "").lower()
    connector = e.get("connector_name", "").lower()
    if e.get("connector_type", "").lower() == "onpremises" and (
        "external" in route or "unusual" in route or connector.startswith("unknown")
    ):
        reasons.append("Review OnPremises connector use and external relay path")
    if e.get("spf") == "pass" and e.get("dmarc") == "pass" and e.get("dkim") in ("none", "fail"):
        reasons.append("Mixed authentication results; validate alignment and provenance")
    if e.get("visible_from_domain") != e.get("envelope_from_domain"):
        reasons.append("Visible From and envelope sender domains differ")
    if reasons:
        return {"event_id": e.get("event_id"), "decision": "ESCALATE_FOR_REVIEW", "reasons": reasons}
    return {"event_id": e.get("event_id"), "decision": "NO_RULE_MATCH_REVIEW_CONTEXT",
            "reasons": ["No heuristic matched; this is not a safety verdict"]}

def main():
    events = json.loads((ROOT/"data/synthetic_events.json").read_text())
    results = [analyze(e) for e in events]
    out = {"case":"Day 59 - Operation SoftSeal", "mode":"synthetic_offline_training",
           "events_analyzed":len(events),
           "escalated_for_review":sum(x["decision"]=="ESCALATE_FOR_REVIEW" for x in results),
           "results":results,
           "limitations":["Synthetic data only","Not Microsoft's detection logic",
                          "Analyst validation of connector, routing and alignment is required"]}
    (ROOT/"output").mkdir(exist_ok=True)
    (ROOT/"output/analysis.json").write_text(json.dumps(out, indent=2)+"\n")
    print(f"Events analysed: {len(events)}")
    print(f"Escalated for review: {out['escalated_for_review']}")
    print("Output: output/analysis.json")

if __name__ == "__main__":
    main()
