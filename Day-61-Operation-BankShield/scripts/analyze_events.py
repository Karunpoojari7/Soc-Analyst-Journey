#!/usr/bin/env python3
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data" / "synthetic_transactions.json"
OUTPUT = ROOT / "output" / "alerts.json"

def analyze(events):
    alerts, grouped = [], defaultdict(list)
    for e in events:
        grouped[e["source_account"]].append(e)
        if e["amount_inr"] >= 1_000_000:
            alerts.append({"event_id":e["event_id"],"rule":"HIGH_VALUE_TRANSFER","severity":"HIGH"})
        if e.get("otp_status") in {"failed","bypassed"}:
            alerts.append({"event_id":e["event_id"],"rule":"OTP_CONTROL_ANOMALY","severity":"CRITICAL"})
        if e.get("approval_status") == "approved" and (not e.get("checker_id") or e.get("checker_id")==e.get("maker_id")):
            alerts.append({"event_id":e["event_id"],"rule":"MAKER_CHECKER_SEPARATION","severity":"CRITICAL"})
    for acct, rows in grouped.items():
        ts = sorted(datetime.fromisoformat(x["timestamp"].replace("Z","+00:00")) for x in rows)
        if len(rows)>=3 and (ts[-1]-ts[0]).total_seconds()<=900:
            alerts.append({"source_account":acct,"rule":"RAPID_TRANSFER_BURST","severity":"HIGH"})
        if len({x["beneficiary"] for x in rows})>=3:
            alerts.append({"source_account":acct,"rule":"BENEFICIARY_FAN_OUT","severity":"HIGH"})
    return alerts

def main():
    events=json.loads(INPUT.read_text())
    alerts=analyze(events)
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    OUTPUT.write_text(json.dumps(alerts,indent=2)+"\n")
    print(f"Events analysed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print(f"Output: {OUTPUT.relative_to(ROOT)}")

if __name__=="__main__":
    main()
