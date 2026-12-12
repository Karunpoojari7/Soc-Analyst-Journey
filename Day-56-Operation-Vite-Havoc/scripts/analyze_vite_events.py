import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze(e):
 s=[]
 if e.get("event")=="vite_dev_server_exposed" and e.get("network_exposed"): s.append("NETWORK_EXPOSED_VITE_DEV_SERVER")
 if e.get("process")=="node.exe" and e.get("child") in ("powershell.exe","curl.exe"): s.append("NODE_SPAWNING_SYSTEM_TOOL")
 if e.get("download")=="cellbudget.exe": s.append("SUSPICIOUS_LOADER_DOWNLOAD")
 if e.get("download")=="battery_chemistry.tsv": s.append("UNUSUAL_DATA_STAGING")
 if e.get("c2")=="kubernetes_api_lookalike": s.append("KUBERNETES_API_LOOKALIKE_BEACON")
 if e.get("injection"): s.append("PROCESS_HOLLOWING_INDICATOR")
 if "PROCESS_HOLLOWING_INDICATOR" in s or ("SUSPICIOUS_LOADER_DOWNLOAD" in s and "NODE_SPAWNING_SYSTEM_TOOL" in s): sev,act="CRITICAL","ISOLATE_HOST_AND_ESCALATE"
 elif "KUBERNETES_API_LOOKALIKE_BEACON" in s or "UNUSUAL_DATA_STAGING" in s: sev,act="HIGH","CORRELATE_PROCESS_NETWORK_AND_FILE_EVENTS"
 elif s: sev,act="MEDIUM","VALIDATE_VITE_EXPOSURE_AND_PROCESS_TREE"
 else: sev,act="INFO","BASELINE_OR_MONITOR"
 return {"event_id":e.get("id"),"host":e.get("host"),"severity":sev,"signals":s,"recommended_action":act,"note":"Synthetic heuristic only; not proof of compromise."}
def main():
 es=json.loads((ROOT/"data/synthetic_vite_events.json").read_text()); alerts=[analyze(e) for e in es]
 counts={x:sum(a["severity"]==x for a in alerts) for x in ("CRITICAL","HIGH","MEDIUM","INFO")}
 out={"lab":"Day 56 - Operation Vite Havoc","cve":"CVE-2026-140097","events_analyzed":len(es),"severity_counts":counts,"alerts":alerts,"scope":"Offline synthetic telemetry only."}
 (ROOT/"output/alerts.json").write_text(json.dumps(out,indent=2) + chr(10))
 print("Events analyzed:",len(es)); print("Severity counts:",counts)
if __name__=="__main__": main()
