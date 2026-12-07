import json
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze(events):
    alerts=[]; denied=Counter()
    for e in events:
        ip=e.get("source_ip","unknown"); status=int(e.get("status",0)); auth=e.get("authenticated",False); allowed=e.get("authorized",False)
        if not auth and 200<=status<300:
            alerts.append({"rule_id":"UNAUTHENTICATED_SUCCESS","severity":"CRITICAL","source_ip":ip,"endpoint":e.get("endpoint"),"description":"Successful API response without authenticated identity"})
        if auth and not allowed and 200<=status<300:
            alerts.append({"rule_id":"UNAUTHORIZED_SUCCESS","severity":"CRITICAL","source_ip":ip,"endpoint":e.get("endpoint"),"description":"Successful API response despite authorization denial"})
        if e.get("action","").lower().startswith("admin") and not allowed:
            alerts.append({"rule_id":"PRIVILEGED_ACTION_WITHOUT_AUTHZ","severity":"HIGH","source_ip":ip,"endpoint":e.get("endpoint"),"description":"Privileged API action without authorization"})
        if status in (401,403): denied[ip]+=1
    for ip,n in denied.items():
        if n>=2: alerts.append({"rule_id":"REPEATED_ACCESS_DENIAL","severity":"MEDIUM","source_ip":ip,"endpoint":None,"description":f"{n} denied requests in supplied synthetic dataset"})
    return alerts
def main():
    events=json.loads((ROOT/"data/synthetic_api_events.json").read_text())
    alerts=analyze(events)
    result={"lab":"Day 51 - Operation Submarine Lockdown","events_analyzed":len(events),"alerts_generated":len(alerts),"alerts":alerts,"disclaimer":"Synthetic data; alerts are investigation leads, not proof of exploitation."}
    (ROOT/"output/alerts.json").write_text(json.dumps(result,indent=2)+"\n")
    print(f"Events analyzed: {len(events)}"); print(f"Alerts generated: {len(alerts)}")
    for a in alerts: print(f"[{a['severity']}] {a['rule_id']} | {a['source_ip']}")
if __name__=="__main__": main()
