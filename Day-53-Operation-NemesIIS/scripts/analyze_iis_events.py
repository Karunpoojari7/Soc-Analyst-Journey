import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze_event(e):
    flags=[]
    if e.get("path_length",0)>=1500: flags.append("UNUSUALLY_LONG_URL_PATH")
    if e.get("path_traversal_pattern"): flags.append("PATH_TRAVERSAL_STYLE_PATH")
    if e.get("cookieless_session_marker"): flags.append("COOKIELESS_SESSION_MARKER")
    if e.get("encoded_unicode_marker"): flags.append("ENCODED_UNICODE_MARKER")
    if e.get("w3wp_child_process"): flags.append("IIS_WORKER_CHILD_PROCESS")
    score=len(flags)
    severity="CRITICAL" if "IIS_WORKER_CHILD_PROCESS" in flags and score>=2 else ("HIGH" if score>=3 else ("MEDIUM" if score else "INFO"))
    return {"event_id":e.get("event_id"),"host":e.get("host"),"source_ip":e.get("source_ip"),"severity":severity,"indicators":flags,"triage":"URGENT_ENDPOINT_AND_PATCH_REVIEW" if severity=="CRITICAL" else ("INVESTIGATE_AND_CORRELATE" if severity in ("HIGH","MEDIUM") else "BASELINE_OR_MONITOR"),"disclaimer":"Heuristic alert; not proof of exploitation."}
def main():
    events=json.loads((ROOT/"data/synthetic_iis_events.json").read_text())
    alerts=[analyze_event(e) for e in events]
    out={"lab":"Day 53 - Operation NemesIIS","cve":"CVE-2026-142748","events_analyzed":len(events),"severity_counts":{s:sum(a["severity"]==s for a in alerts) for s in ("CRITICAL","HIGH","MEDIUM","INFO")},"alerts":alerts,"scope":"Synthetic IIS telemetry only; no network requests or exploit code."}
    (ROOT/"output/alerts.json").write_text(json.dumps(out,indent=2)+"\\n")
    print("Events analyzed:",len(events),"Severity counts:",out["severity_counts"])
    for a in alerts:
        if a["severity"]!="INFO": print(a["event_id"],a["severity"],",".join(a["indicators"]))
if __name__=="__main__": main()
