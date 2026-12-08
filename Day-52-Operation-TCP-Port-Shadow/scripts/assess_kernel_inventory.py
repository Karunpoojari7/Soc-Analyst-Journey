import json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIXED={(6,1):194,(6,6):164,(6,12):121,(6,18):67,(7,3):8}
def version_status(v):
    m=re.match(r"^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$",v)
    if not m:
        rc=re.match(r"^7\.4\.0-rc(\d+)",v)
        return "FIXED" if rc and int(rc.group(1))>=4 else ("BELOW_FIXED_RELEASE" if rc else "UNKNOWN")
    a,c,p=map(int,m.groups())
    if (a,c) in FIXED: return "FIXED" if p>=FIXED[(a,c)] else "BELOW_FIXED_RELEASE"
    if (a,c)==(7,4): return "FIXED"
    return "UNKNOWN"
def assess(h):
    s=version_status(h.get("kernel",""))
    wild=h.get("listener","").startswith("0.0.0.0:")
    shared=bool(h.get("shared_local_users",False))
    checked=bool(h.get("vendor_advisory_checked",False))
    findings=[]
    if s=="BELOW_FIXED_RELEASE": findings.append("KERNEL_BELOW_PUBLISHED_FIXED_RELEASE")
    if s=="UNKNOWN": findings.append("VERIFY_DISTRIBUTION_VENDOR_ADVISORY")
    if wild: findings.append("TCP_WILDCARD_LISTENER_PRESENT")
    if shared: findings.append("UNTRUSTED_LOCAL_CODE_OR_USERS_POSSIBLE")
    risk="PRIORITIZE_REVIEW" if s=="BELOW_FIXED_RELEASE" and wild and shared else ("VERIFY_WITH_VENDOR" if s=="UNKNOWN" or not checked else "ROUTINE_REVIEW")
    return {"asset":h.get("asset"),"kernel":h.get("kernel"),"version_assessment":s,"listener":h.get("listener"),"risk_triage":risk,"findings":findings,"note":"Inventory triage only; not proof of exploitability or compromise."}
def analyze(hosts): return [assess(h) for h in hosts]
def main():
    hosts=json.loads((ROOT/"data/synthetic_host_inventory.json").read_text())
    rows=analyze(hosts)
    out={"lab":"Day 52 - Operation TCP Port Shadow","cve":"CVE-2026-143532","hosts_analyzed":len(hosts),"priority_review":sum(x["risk_triage"]=="PRIORITIZE_REVIEW" for x in rows),"vendor_verification_required":sum(x["risk_triage"]=="VERIFY_WITH_VENDOR" for x in rows),"results":rows,"disclaimer":"Synthetic inventory only; no sockets or network traffic used."}
    (ROOT/"output/assessment.json").write_text(json.dumps(out,indent=2)+"\\n")
    print("Hosts analyzed:",len(hosts))
    print("Priority review:",out["priority_review"])
    print("Vendor verification required:",out["vendor_verification_required"])
if __name__=="__main__": main()
