"""Deterministic public-profile differential conformance campaign (synthetic keys only)."""
from __future__ import annotations
import argparse, copy, hashlib, json, pathlib, subprocess, sys, tempfile
from dataclasses import asdict
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exit0 import canonical, decode, genesis, append, verify, pubkey, Invalid
from exit0.core import sign, FORMAT

def test_key(i,role):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"EXIT0-ONLY-TEST:{i}:{role}".encode()).digest())

def forged(bundle,signer,**overrides):
    v=verify(bundle)
    b={"v":1,"kind":"set","actor":pubkey(signer),"object":v.object_id,"parent":v.head,
       "n":len(v.history),"key":"status","value":"synthetic",**overrides}
    return {"format":FORMAT,"events":[*bundle["events"],sign(signer,b)]}

def build():
    cases=[]
    def add(name,value,expected):
        wire=value if isinstance(value,bytes) else canonical(value)
        cases.append({"id":name,"wire":wire.hex(),"expected":expected})
    for i in range(16):
        owner,delegate,outsider=(test_key(i,x) for x in ("owner","delegate","outsider"))
        root=genesis(owner,{"title":f"Synthetic {i}", "status":"draft"},hashlib.sha256(f"case:{i}".encode()).hexdigest())
        granted=append(root,owner,"grant",delegate=pubkey(delegate),keys=["status"])
        written=append(granted,delegate,"set",key="status",value=f'review {i} "quoted" backslash \\')
        revoked=append(written,owner,"revoke",delegate=pubkey(delegate))
        final=append(revoked,owner,"set",key="title",value="continued")
        pre=f"{i:02d}/"
        # Expected labels are established by construction, not by a verifier under test.
        for label, bundle in [("genesis",root),("grant",granted),("delegate-set",written),("revoke",revoked),("owner-set",final)]:
            add(pre+label,bundle,True)
        add(pre+"ungranted-signer",forged(root,outsider),False)
        add(pre+"delegation-out-of-scope",forged(granted,delegate,key="title"),False)
        add(pre+"revoked-signer",forged(revoked,delegate),False)
        add(pre+"wrong-parent",forged(revoked,owner,parent="00"*32),False)
        add(pre+"wrong-object",forged(revoked,owner,object="00"*32),False)
        add(pre+"wrong-sequence",forged(revoked,owner,n=99),False)
        add(pre+"unknown-mandatory-field",forged(revoked,owner,extra="x"),False)
        tampered=copy.deepcopy(written); sig=tampered["events"][-1]["sig"]
        tampered["events"][-1]["sig"]=("0" if sig[0]!="0" else "1")+sig[1:]
        add(pre+"signature-tamper",tampered,False)
        raw=canonical(root)
        add(pre+"trailing-whitespace",raw+b"\n",False)
        add(pre+"duplicate-property",raw.replace(b'"format":',b'"format":"wrong","format":'),False)
        add(pre+"truncation",raw[:-1],False)
    return cases

def python_result(case):
    try:
        v=verify(decode(bytes.fromhex(case["wire"])))
        return {"id":case["id"],"accepted":True,"view":asdict(v)}
    except Invalid:
        return {"id":case["id"],"accepted":False}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report",type=pathlib.Path)
    args=ap.parse_args()
    cases=build()
    corpus=json.dumps(cases,sort_keys=True,separators=(",",":")).encode()
    with tempfile.TemporaryDirectory(prefix="exit0-corpus-") as tmp:
        p=pathlib.Path(tmp)/"corpus.json";p.write_bytes(corpus)
        proc=subprocess.run(["node",str(ROOT/"scripts/verify_corpus.mjs"),str(p)],
                            check=True,capture_output=True,text=True,timeout=60)
        node=json.loads(proc.stdout)
    if len(node)!=len(cases): raise SystemExit("Node response cardinality mismatch")
    mismatches=[]
    for case,n in zip(cases,node):
        p=python_result(case)
        if n!=p or p["accepted"]!=case["expected"]:
            mismatches.append({"id":case["id"],"expected":case["expected"],
                              "python":p.get("accepted"),"node":n.get("accepted")})
    report={"campaign":"EXIT0-v1-synthetic-differential","cases":len(cases),
            "expected_valid":sum(c["expected"] for c in cases),
            "expected_invalid":sum(not c["expected"] for c in cases),
            "complete_view_comparison_for_accepted_cases":True,
            "corpus_sha256":hashlib.sha256(corpus).hexdigest(),
            "mismatches":mismatches,"result":"PASS" if not mismatches else "FAIL",
            "scope":"Same-team distinct implementations; deterministic synthetic corpus, not fuzz completeness or independent scientific validation."}
    result=json.dumps(report,indent=2)+"\n"
    if args.report: args.report.write_text(result)
    print(result,end="")
    if mismatches: raise SystemExit(1)

if __name__=="__main__":main()
