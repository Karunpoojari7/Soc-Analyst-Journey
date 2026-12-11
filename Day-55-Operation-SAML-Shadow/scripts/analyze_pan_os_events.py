import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def analyze(e):
    s=[]
    if e.get("kind")=="saml_auth" and e.get("signature")=="invalid": s.append("SAML_SIGNATURE_VALIDATION_FAILURE")
    if e.get("kind")=="saml_auth" and e.get("signature")=="unverified": s.append("SAML_SIGNATURE_NOT_VERIFIED")
    if e.get("internal_request"): s.append("UNEXPECTED_FIREWALL_INTERNAL_REQUEST")
    if e.get("reboot"): s.append("FIREWALL_REBOOT_OR_HEALTH_DISRUPTION")
    if e.get("admin_access") and e.get("signature")!="valid": s.append("ADMIN_ACCESS_WITHOUT_VALID_SIGNATURE")
    if "SAML_SIGNATURE_NOT_VERIFIED" in s and ("UNEXPECTED_FIREWALL_INTERNAL_REQUEST" in s or "FIREWALL_REBOOT_OR_HEALTH_DISRUPTION" in s):
        severity,action="CRITICAL","ESCALATE_AND_VALIDATE_DEVICE_AND_INTERNAL_REQUEST_ACTIVITY"
    elif "UNEXPECTED_FIREWALL_INTERNAL_REQUEST" in s or "FIREWALL_REBOOT_OR_HEALTH_DISRUPTION" in s:
        severity,action="HIGH","CORRELATE_SAML_AUTH_FIREWALL_HEALTH_AND_INTERNAL_SERVICE_LOGS"
    elif s:
        severity,action="MEDIUM","REVIEW_SAML_IDP_SIGNATURE_AND_AUTHENTICATION_LOGS"
    else: severity,action="INFO","BASELINE_OR_MONITOR"
    return {"event_id":e.get("id"),"device":e.get("device"),"severity":severity,"signals":s,"recommended_action":action,"source":e.get("source"),"note":"Synthetic heuristic only; not proof of exploitation or CVE attribution."}
def main():
    es=json.loads((ROOT/"data/synthetic_pan_os_events.json").read_text()); alerts=[analyze(e) for e in es]
    counts={x:sum(a["severity"]==x for a in alerts) for x in ("CRITICAL","HIGH","MEDIUM","INFO")}
    out={"lab":"Day 55 - Operation SAML Shadow","reference":"CVE-2026-0342","events_analyzed":len(es),"severity_counts":counts,"alerts":alerts,"scope":"Offline synthetic telemetry only."}
    (ROOT/"output/alerts.json").write_text(json.dumps(out,indent=2)+"\n")
    print("Events analyzed:",len(es)); print("Severity counts:",counts)
    for a in alerts:
        if a["severity"]!="INFO": print(a["event_id"],a["severity"],",".join(a["signals"]))
if __name__=="__main__": main()
