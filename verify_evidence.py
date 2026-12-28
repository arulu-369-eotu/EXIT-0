"""Verify a public EXIT/0 local-demo evidence directory."""
import argparse
import json
from dataclasses import asdict
from pathlib import Path
from exit0 import decode
from exit0.challenge import check_continuation

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence_dir",type=Path)
    p.add_argument("--pinned-object",required=True)
    p.add_argument("--pinned-head",required=True)
    p.add_argument("--challenge",required=True)
    p.add_argument("--actor",required=True)
    args=p.parse_args()
    d=args.evidence_dir
    saved=json.loads((d/"receipt.json").read_text())
    result=asdict(check_continuation(decode((d/"before.json").read_bytes()),
                                 decode((d/"after.json").read_bytes()),args.challenge,args.actor,
                                 args.pinned_object,args.pinned_head))
    if result!=saved["receipt"]: raise SystemExit("recorded receipt mismatch")
    print(json.dumps({"verification":"PASS","scope":"signed transition relative to supplied anchors; not proof of platform disappearance","receipt":result},indent=2))
if __name__=="__main__": main()
