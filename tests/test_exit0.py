import copy
import json
import pathlib
import subprocess
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exit0 import Invalid, append, canonical, compare, decode, genesis, pubkey, verify
from exit0.core import FORMAT, sign

ROOT = pathlib.Path(__file__).resolve().parents[1]
JS = ROOT / "js/exit0.mjs"

class TestExit0(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(1,33)) # fixed TEST key; never use for real data
        self.owner = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.delegate = Ed25519PrivateKey.from_private_bytes(bytes(range(33,65)))
        self.attacker = Ed25519PrivateKey.from_private_bytes(bytes(range(65,97)))
        self.root = genesis(self.owner, {"title":"Portable knowledge","status":"draft"}, "ab"*32)
        self.granted = append(self.root, self.owner, "grant", delegate=pubkey(self.delegate), keys=["status"])

    def attack_event(self, base, signing_key, kind, **extras):
        view = verify(base)
        b = {"v":1,"kind":kind,"actor":pubkey(signing_key),"object":view.object_id,"parent":view.head,"n":len(view.history),**extras}
        return {"format":FORMAT,"events":[*base["events"],sign(signing_key,b)]}

    def node(self, *args, ok=True):
        result = subprocess.run(["node",str(JS),*map(str,args)], capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode==0,ok, f"{result.stdout}\n{result.stderr}")
        return result.stdout.strip()

    def assert_node_reject(self, bundle_or_bytes):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/"bad.json"
            p.write_bytes(bundle_or_bytes if isinstance(bundle_or_bytes,bytes) else canonical(bundle_or_bytes))
            self.node("verify",p,ok=False)

    def test_01_genesis_valid(self):
        v=verify(self.root)
        self.assertEqual(v.state["status"],"draft")
        self.assertEqual(v.owner,pubkey(self.owner))
        self.assertEqual(v.head,v.object_id)

    def test_02_owner_transition(self):
        b=append(self.root,self.owner,"set",key="status",value="published")
        self.assertEqual(verify(b).state["status"],"published")
        self.assertEqual(verify(self.root).state["status"],"draft")
        self.assertEqual(compare(self.root,b),"a-ancestor")

    def test_03_delegate_granted(self):
        b=append(self.granted,self.delegate,"set",key="status",value="review")
        self.assertEqual(verify(b).state["status"],"review")
        self.assertEqual(verify(b).grants[pubkey(self.delegate)],["status"])

    def test_04_unauthorized_delegate(self):
        bad=self.attack_event(self.granted,self.delegate,"set",key="title",value="takeover")
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_05_no_grant(self):
        bad=self.attack_event(self.root,self.attacker,"set",key="status",value="takeover")
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_06_revoke(self):
        b=append(self.granted,self.owner,"revoke",delegate=pubkey(self.delegate))
        bad=self.attack_event(b,self.delegate,"set",key="status",value="takeover")
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_07_delegate_cannot_manage_grant(self):
        bad=self.attack_event(self.granted,self.delegate,"grant",delegate=pubkey(self.attacker),keys=["title"])
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_08_tamper_payload(self):
        bad=copy.deepcopy(self.root); bad["events"][0]["body"]["state"]["status"]="tampered"
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_09_wrong_parent_even_when_signed(self):
        bad=self.attack_event(self.root,self.owner,"set",key="title",value="x",parent="00"*32)
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_10_wrong_object_even_when_signed(self):
        bad=self.attack_event(self.root,self.owner,"set",key="title",value="x",object="00"*32)
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_11_bad_sequence(self):
        bad=self.attack_event(self.root,self.owner,"set",key="title",value="x",n=2)
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_12_replay(self):
        b=append(self.root,self.owner,"set",key="status",value="done")
        bad={"format":FORMAT,"events":[*b["events"],b["events"][-1]]}
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_13_reorder(self):
        b=append(self.granted,self.delegate,"set",key="status",value="done")
        bad={"format":FORMAT,"events":[b["events"][0],b["events"][2],b["events"][1]]}
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_14_fork_quarantine(self):
        a=append(self.root,self.owner,"set",key="status",value="a")
        b=append(self.root,self.owner,"set",key="status",value="b")
        self.assertEqual(compare(a,b),"fork-quarantine")
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)
            (p/"a").write_bytes(canonical(a)); (p/"b").write_bytes(canonical(b))
            self.assertEqual(self.node("compare",p/"a",p/"b"),"fork-quarantine")

    def test_15_different_object(self):
        other=genesis(self.owner,{"title":"Portable knowledge","status":"draft"},"cd"*32)
        self.assertEqual(compare(self.root,other),"different-object")

    def test_16_canonical_roundtrip(self):
        self.assertEqual(decode(canonical(self.root)),self.root)

    def test_17_duplicate_keys(self):
        raw=canonical(self.root).replace(b'"format":',b'"format":"other","format":')
        with self.assertRaises(Invalid): decode(raw)
        self.assert_node_reject(raw)

    def test_18_noncanonical_whitespace(self):
        raw=canonical(self.root)+b"\n"
        with self.assertRaises(Invalid): decode(raw)
        self.assert_node_reject(raw)

    def test_19_unknown_fields(self):
        bad=self.attack_event(self.root,self.owner,"set",key="title",value="x",unexpected="x")
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_20_unsupported_operation(self):
        bad=self.attack_event(self.root,self.owner,"delete")
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_21_non_ascii(self):
        with self.assertRaises(Invalid): genesis(self.owner,{"title":"café"})

    def test_22_key_order(self):
        bad=self.attack_event(self.root,self.owner,"grant",delegate=pubkey(self.delegate),keys=["title","status"])
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_23_duplicate_grant_keys(self):
        bad=self.attack_event(self.root,self.owner,"grant",delegate=pubkey(self.delegate),keys=["status","status"])
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_24_size_limit(self):
        with self.assertRaises(Invalid): decode(b"x"*(1048576+1))
        with self.assertRaises(Invalid): genesis(self.owner,{"title":"x"*513})

    def test_25_unknown_version(self):
        bad=self.attack_event(self.root,self.owner,"set",key="title",value="x",v=2)
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_26_independent_runtime_continuation(self):
        # Original runtime produces public bundle, then an unrelated JS runtime reads
        # and extends it using separately held authorized key. Python validates result.
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)
            a=path/"export.json"; b=path/"imported.json"; k=path/"test.seed"
            a.write_bytes(canonical(self.granted)); k.write_bytes(self.seed)
            pv=verify(self.granted)
            jv=json.loads(self.node("verify",a))
            self.assertEqual(jv["object_id"],pv.object_id)
            self.assertEqual(jv["head"],pv.head)
            self.assertEqual(jv["grants"],pv.grants)
            self.node("set",a,k,"title","Continued independently",b)
            out=decode(b.read_bytes())
            self.assertEqual(verify(out).state["title"],"Continued independently")
            self.assertEqual(compare(self.granted,out),"a-ancestor")
            self.assertEqual(json.loads(self.node("verify",b))["head"], verify(out).head)

    def test_27_detached_history(self):
        b=append(self.root,self.owner,"set",key="title",value="new")
        b["events"][0]["body"]["state"]["title"]="mutated"
        self.assertEqual(verify(self.root).state["title"],"Portable knowledge")

    def test_28_wrong_signature(self):
        bad=copy.deepcopy(self.root)
        sig=bad["events"][0]["sig"]
        bad["events"][0]["sig"]=("0" if sig[0]!="0" else "1")+sig[1:]
        with self.assertRaises(Invalid): verify(bad)
        self.assert_node_reject(bad)

    def test_29_revocation_is_branch_local(self):
        old_branch=append(self.granted,self.delegate,"set",key="status",value="offline")
        new_branch=append(self.granted,self.owner,"revoke",delegate=pubkey(self.delegate))
        self.assertEqual(compare(old_branch,new_branch),"fork-quarantine")

    def test_30_reserved_field(self):
        with self.assertRaises(Invalid): append(self.root,self.owner,"set",key="title",value="x",n=9)

if __name__=="__main__": unittest.main()
