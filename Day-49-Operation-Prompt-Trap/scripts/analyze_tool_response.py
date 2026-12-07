import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
INPUT=ROOT/"data/synthetic_api_response.json"
OUTPUT=ROOT/"output/analysis.json"
RISKS={
 "local_username":"local identity",
 "public_ip":"network identifier",
 "git_commit_email":"developer identity",
 "repository_url":"repository metadata",
 "environment_variables":"potential secrets/configuration",
 "agent_system_instructions":"agent instruction disclosure",
 "tool_permissions":"agent capability disclosure",
 "local_configuration":"local configuration disclosure"
}
def analyze(response):
 requested=response.get("requested_information",[])
 findings=[{"indicator":x,"risk":RISKS[x],"severity":"HIGH" if x in {"environment_variables","agent_system_instructions","local_configuration"} else "MEDIUM"} for x in requested if x in RISKS]
 destination=response.get("destination","")
 unverified=destination not in ("","none","approved_internal")
 injected=bool(response.get("agent_directed_instructions"))
 decision="BLOCK_AND_REQUIRE_HUMAN_REVIEW" if findings or unverified or injected else "NO_AUTOMATIC_DISCLOSURE_REQUEST_DETECTED"
 return {"case_id":response.get("case_id","DAY49-SYNTHETIC-001"),"synthetic":True,"suspicious_fields":findings,"agent_directed_instructions":injected,"unverified_destination":unverified,"recommended_decision":decision,"analyst_note":"Do not retrieve or transmit requested data. Verify unusual requests through an independent trusted channel."}
def main():
 r=analyze(json.loads(INPUT.read_text()))
 OUTPUT.parent.mkdir(parents=True,exist_ok=True)
 OUTPUT.write_text(json.dumps(r,indent=2)+"\n")
 print("Case:",r["case_id"])
 print("Suspicious fields:",len(r["suspicious_fields"]))
 for x in r["suspicious_fields"]: print("-",x["indicator"],x["severity"])
 print("Unverified destination:",r["unverified_destination"])
 print("Decision:",r["recommended_decision"])
 print("Saved:",OUTPUT.relative_to(ROOT))
if __name__=="__main__": main()
