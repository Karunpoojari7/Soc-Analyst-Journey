import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze(e):
 s=[]
 if e.get("theme")=="urgent_flood_casualty_request": s.append("DISASTER_THEMED_URGENT_LURE")
 if e.get("sender")=="compromised_trusted_account": s.append("SUSPICIOUS_TRUSTED_SENDER_CONTEXT")
 if e.get("archive")=="tar_gz_to_zip": s.append("NESTED_ARCHIVE_CHAIN")
 if e.get("execution") in ("dll_loader","headache_loader"): s.append("DLL_LOADER_INDICATOR")
 if e.get("execution")=="sliver_indicator": s.append("SLIVER_IMPLANT_INDICATOR")
 if e.get("beacon"): s.append("PERIODIC_OUTBOUND_BEACON")
 if e.get("archive")=="word_ole" or e.get("execution")=="ole_extraction": s.append("OLE_EXTRACTION_INDICATOR")
 if "SLIVER_IMPLANT_INDICATOR" in s: sev,act="CRITICAL","ISOLATE_AND_ESCALATE"
 elif "DLL_LOADER_INDICATOR" in s or "OLE_EXTRACTION_INDICATOR" in s: sev,act="HIGH","PRESERVE_ENDPOINT_EVIDENCE"
 elif s: sev,act="MEDIUM","REVIEW_EMAIL_AND_ARCHIVE_CHAIN"
 else: sev,act="INFO","BASELINE_OR_MONITOR"
 return {"event_id":e.get("id"),"source":e.get("source"),"severity":sev,"signals":s,"recommended_action":act,"note":"Synthetic heuristic only; not proof of compromise."}
def main():
 es=json.loads((ROOT/"data/synthetic_events.json").read_text()); alerts=[analyze(e) for e in es]
 counts={x:sum(a["severity"]==x for a in alerts) for x in ("CRITICAL","HIGH","MEDIUM","INFO")}
 out={"lab":"Day 57 - Operation FloodLure","events_analyzed":len(es),"severity_counts":counts,"alerts":alerts,"scope":"Offline synthetic telemetry only."}
 (ROOT/"output/alerts.json").write_text(json.dumps(out,indent=2) + chr(10))
 print("Events analyzed:",len(es)); print("Severity counts:",counts)
if __name__=="__main__": main()
