import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def u8(value): return value & 0xff
def vulnerable_offset(value): return u8(value)
def fixed_offset(value): return int(value)
def scenario(offset_fn):
    full=260
    stored=offset_fn(full)
    # Abstract parser labels; not actual packet parsing.
    conntrack_port=53 if stored != full else 9999
    receiver_port=9999
    return {"full_offset":full,"stored_offset":stored,"conntrack_port":conntrack_port,
      "receiver_port":receiver_port,"firewall_decision":"ALLOW" if conntrack_port==53 else "BLOCK",
      "receiver_policy":"BLOCK" if receiver_port==9999 else "ALLOW",
      "interpretations_match":conntrack_port==receiver_port,"synthetic":True}
def main():
    result={"lab":"Day 48 - Operation IPv6 Shadow","cve":"CVE-2026-139281",
      "mode":"abstract simulation; no network traffic generated",
      "vulnerable_model":scenario(vulnerable_offset),"fixed_model":scenario(fixed_offset)}
    out=ROOT/"output/simulation_result.json"; out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result,indent=2)+"\n")
    print("VULNERABLE MODEL:",result["vulnerable_model"])
    print("FIXED MODEL:",result["fixed_model"])
    print("Saved",out.relative_to(ROOT))
if __name__=="__main__": main()
