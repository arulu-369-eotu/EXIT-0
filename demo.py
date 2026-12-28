"""Run a local cross-language exit-continuity demonstration with ephemeral keys."""
from dataclasses import asdict
import argparse
import json
import pathlib
import secrets
import subprocess
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exit0 import canonical, decode, genesis, verify, pubkey, append
from exit0.challenge import check_continuation

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir",type=pathlib.Path,help="new directory for public evidence; never exports keys")
    args=parser.parse_args()
    root = pathlib.Path(__file__).resolve().parent
    owner_seed = secrets.token_bytes(32)
    owner = Ed25519PrivateKey.from_private_bytes(owner_seed)
    successor_seed = secrets.token_bytes(32)
    successor = Ed25519PrivateKey.from_private_bytes(successor_seed)
    before = genesis(owner, {"title":"An internet object", "status":"alive"})
    before = append(before,owner,"grant",delegate=pubkey(successor),keys=["exit.challenge"])
    view = verify(before)
    challenge = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="exit0-demo-") as tmp:
        p = pathlib.Path(tmp)
        export, key_path, resumed = p/"export.json", p/"successor.seed", p/"resumed.json"
        export.write_bytes(canonical(before))
        with key_path.open("xb") as f:
            key_path.chmod(0o600)
            f.write(successor_seed)
        # The successor receives the public export and its own key, not the owner's key.
        subprocess.run(["node",str(root/"js/exit0.mjs"),"set",str(export),str(key_path),
                        "exit.challenge",challenge,str(resumed)],check=True,timeout=15)
        after=decode(resumed.read_bytes())
        receipt=check_continuation(before,after,challenge,
                                   pubkey(successor),view.object_id,view.head)
        result={"result":"PASS","claim":"valid pinned-head continuation in a separate implementation",
                "original_runtime":"Python","successor_runtime":"Node.js",
                "external_network_required":False,
                "scope":"local process demonstration; not third-party audit or proof of host destruction",
                "receipt":asdict(receipt)}
        if args.evidence_dir:
            args.evidence_dir.mkdir(parents=True,exist_ok=False)
            (args.evidence_dir/"before.json").write_bytes(canonical(before))
            (args.evidence_dir/"after.json").write_bytes(canonical(after))
            (args.evidence_dir/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))

if __name__=="__main__": main()
