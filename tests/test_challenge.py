import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exit0 import Invalid, append, genesis, verify, pubkey
from exit0.challenge import check_continuation

class TestChallenge(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.from_private_bytes(b"\x01"*32)
        self.actor=pubkey(self.key)
        self.before=genesis(self.key,{"status":"draft"},"ab"*32)
        self.view=verify(self.before)
        self.challenge="cd"*32
        self.after=append(self.before,self.key,"set",key="exit.challenge",value=self.challenge)

    def check(self, after, **kw):
        args={"before":self.before,"after":after,"challenge":self.challenge,"expected_actor":self.actor,
              "pinned_object":self.view.object_id,"pinned_head":self.view.head}
        args.update(kw)
        return check_continuation(**args)

    def test_exact_valid_extension(self):
        self.assertEqual(self.check(self.after).after_head,verify(self.after).head)
    def test_stale_response(self):
        with self.assertRaises(Invalid): self.check(self.before)
    def test_anchor_substitution(self):
        with self.assertRaises(Invalid): self.check(self.after,pinned_object="00"*32)
    def test_rollback_or_wrong_head(self):
        with self.assertRaises(Invalid): self.check(self.after,pinned_head="00"*32)
    def test_wrong_challenge(self):
        with self.assertRaises(Invalid): self.check(self.after,challenge="ef"*32)
    def test_multiple_events(self):
        extra=append(self.after,self.key,"set",key="status",value="extra")
        with self.assertRaises(Invalid): self.check(extra)
    def test_wrong_actor(self):
        with self.assertRaises(Invalid): self.check(self.after,expected_actor="00"*32)
    def test_wrong_field(self):
        other=append(self.before,self.key,"set",key="status",value=self.challenge)
        with self.assertRaises(Invalid): self.check(other)

if __name__=="__main__": unittest.main()
