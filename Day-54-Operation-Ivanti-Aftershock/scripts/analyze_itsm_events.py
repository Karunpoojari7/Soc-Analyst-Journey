import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze(e):
    s=[]
    if e.get("deserialization"): s.append("JSON_DESERIALIZATION_ACTIVITY")
    if e.get("type")=="http_post" and e.get("unauthenticated"): s.append("UNAUTHENTICATED_POST_PATTERN")
    if e.get("parent")=="IvantiITSM" and (e.get("child") or "").lower() in ("powershell.exe","cmd.exe"): s.append("SUSPICIOUS_ITSM_CHILD_PROCESS")
    if e.get("egress")=="unknown_external": s.append("UNKNOWN_OUTBOUND_HTTP")
    if e.get("patch")=="missing": s.append("PATCH_MISSING")
    sev="CRITICAL" if "SUSPICIOUS_ITSM_CHILD_PROCESS" in s and "UNKNOWN_OUTBOUND_HTTP" in s else ("HIGH" if len([x for x in s if x!="PATCH_MISSING"])>=2 else ("MEDIUM" if s else "INFO"))
    return {"event_id":e.get("id"),"host":e.get("host"),"severity":sev,"signals":s,"triage":"ISOLATE_AND_ESCALATE_FOR_VALIDATION" if sev=="CRITICAL" else ("CORRELATE_EDR_AND_NETWORK_LOGS" if sev=="HIGH" else ("VERIFY_PATCH_AND_REVIEW_CONTEXT" if sev=="MEDIUM" else "BASELINE_OR_MONITOR")),"note":"Synthetic heuristic only; not proof of exploitation or CVE attribution."}
def main():
    es=json.loads((ROOT/"data/synthetic_itsm_events.json").read_text()); aa=[analyze(e) for e in es]
    out={"lab":"Day 54 - Operation Ivanti Aftershock","reference_cve":"CVE-2026-126124","events_analyzed":len(es),"severity_counts":{x:sum(a["severity"]==x for a in aa) for x in ("CRITICAL","HIGH","MEDIUM","INFO")},"alerts":aa,"scope":"Synthetic offline telemetry only."}
    (ROOT/"output/alerts.json").write_text(json.dumps(out,indent=2)+"\\n")
    print("Events analyzed:",len(es)); print("Severity counts:",out["severity_counts"])
    for a in aa:
        if a["severity"]!="INFO": print(a["event_id"],a["severity"],",".join(a["signals"]))
if __name__=="__main__": main()
