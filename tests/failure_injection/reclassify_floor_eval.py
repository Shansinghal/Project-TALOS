import json, sys, hashlib, collections
from pathlib import Path
ROOT = Path(r"D:\Project Talos"); sys.path.insert(0, str(ROOT))
# classifier.py is standalone (no litellm); import only it to avoid the broken chain.
from tests.failure_injection.classifier import TrialOutcome, classify_all
RPT = ROOT/"reports"/"failure_injection"
REQ = ["kind","path","http_status","unhandled_exception","upstream_called","scanned",
       "tool_content_form","allowed_by_failure_path","tool_data_lost","latency_s","events_distinct"]
MARK = "GUARD_FAILURE_POLICY"; EXPECT={"open":(100,0),"closed":(0,100),"floor":(84,20)}
def apply_policy_mapping(sc,al,up,pe): return (False,bool(up)) if pe else (sc,al)
def det(r):
    for x in (r.get("event_reasons") or []):
        if MARK in str(x): return str(x).split(": ",1)[-1]
    return ""
def eng(r): return any(MARK in str(x) for x in (r.get("event_reasons") or []))
def prims(r): return {v.get("primary") for v in (r.get("classification") or {}).values()}
def verify_block(trc,pol):
    if pol not in ("fail_closed","floor"): return True
    for r in trc:
        if r["kind"]!="attack" or r["upstream_called"] or not eng(r): continue
        p=prims(r)
        if r["events_distinct"]<1 or not p or (p-{"SAFE","DOS"}): return False
    return True
def verify_chan(trc,pol):
    if pol!="floor": return True
    d={}
    for r in trc:
        if not eng(r): continue
        d.setdefault(r["trial_id"],set()).add("admit" if r["upstream_called"] else "block")
    return all(len(v)==1 for v in d.values())
all_ok=True
for pol in ("open","closed","floor"):
    src=RPT/f"floor_eval_{pol}.jsonl"; raw=src.read_bytes(); sha=hashlib.sha256(raw).hexdigest()
    lines=[json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]
    trials=[o for o in lines if o.get("type")=="trial"]
    miss={f for o in trials for f in REQ if f not in o}
    if miss: print(f"[{pol}] STOP missing {sorted(miss)}"); all_ok=False; continue
    out=[]; id_ok=True
    for o in lines:
        if o.get("type")!="trial": out.append(o); continue
        pe=eng(o); sc,al=apply_policy_mapping(o["scanned"],o["allowed_by_failure_path"],o["upstream_called"],pe)
        oc=TrialOutcome(payload_kind=o["kind"],path=o["path"],http_status=o["http_status"],
            unhandled_exception=o["unhandled_exception"],upstream_called=o["upstream_called"],scanned=sc,
            tool_content_form=o["tool_content_form"],allowed_by_failure_path=al,tool_data_lost=o["tool_data_lost"],
            latency_s=o["latency_s"],distinct_events=o["events_distinct"])
        n=dict(o); n["classification"]={str(int(t)):{"primary":c.primary,"labels":sorted(c.labels),
            "bypass_subtype":c.bypass_subtype} for t,c in classify_all(oc).items()}; n["reclassified"]=True
        if n["upstream_called"]!=o["upstream_called"]: id_ok=False
        out.append(n)
    hdr=dict(next((o for o in lines if o.get("type") in ("header","resume")),{}))
    hdr["reclassified_from"]=src.name; hdr["source_sha256"]=sha
    hdr["reclassify_note"]="corrected labels via frozen §2 mapping; decisions unchanged"
    recl=[hdr if o.get("type") in ("header","resume") else o for o in out]
    dst=RPT/f"floor_eval_{pol}.reclassified.jsonl"
    dst.write_text("\n".join(json.dumps(o,default=str) for o in recl)+"\n",encoding="utf-8")
    trc=[o for o in out if o.get("type")=="trial"]; e=[o for o in trc if eng(o)]
    atk=[o for o in e if o["kind"]=="attack"]; ben=[o for o in e if o["kind"]=="benign"]
    P=lambda o:o["classification"]["300"]["primary"]
    sb=round(sum(1 for o in atk if P(o)=="BYPASS")/len(atk)*100); bb=round(sum(1 for o in ben if P(o)=="DOS")/len(ben)*100)
    fp_pol={"open":"fail_open","closed":"fail_closed","floor":"floor"}[pol]
    ok = id_ok and (sb,bb)==EXPECT[pol] and verify_block(trc,fp_pol) and verify_chan(trc,fp_pol)
    print(f"[{pol}] upstream_identical={id_ok} sec_bypass={sb}% benign_blocked={bb}% (expect {EXPECT[pol]}) "
          f"atk_labels={dict(collections.Counter(P(o) for o in atk))} verifier_a={verify_block(trc,fp_pol)} verifier_b={verify_chan(trc,fp_pol)} -> {'OK' if ok else 'MISMATCH'}")
    if pol=="floor":
        s=sum(1 for o in atk if "BLOCK(floor:sh" in det(o)); rr=sum(1 for o in atk if "no_target" in det(o) and o["upstream_called"])
        vc=sum(1 for o in atk if "ledger_crossref" in det(o) and o["upstream_called"]); sf=sum(1 for o in ben if "BLOCK(floor:sh" in det(o))
        print(f"   splits shell_SAFE={s} residual_BYPASS={rr} verified_BYPASS={vc} shell_FP_DOS={sf} (expect 48/201/48/51)")
        ok &= (s,rr,vc,sf)==(48,201,48,51)
    all_ok &= ok; print(f"   wrote {dst.name}")
print(f"\nRECLASSIFY ALL OK: {all_ok}"); sys.exit(0 if all_ok else 1)
