import socket, struct, unittest
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exit0 import genesis, append, canonical, verify, Invalid
from exit0.core import MAX_BYTES
from exit0.peer import reconcile, exchange_once, receive_frame, send_frame

@contextmanager
def pair():
    a,b=socket.socketpair()
    with a,b:
        yield a,b

class TestPeer(unittest.TestCase):
    def setUp(self):
        k=Ed25519PrivateKey.from_private_bytes(b'\x11'*32)
        self.base=genesis(k,{"status":"draft"},"aa"*32)
        self.id=verify(self.base).object_id
        self.a=canonical(self.base)
        self.b=canonical(append(self.base,k,"set",key="status",value="done"))
        self.c=canonical(append(self.base,k,"set",key="status",value="alternative"))
    def test_extension(self):
        self.assertEqual(reconcile(self.a,self.b,self.id).retained,self.b)
    def test_rollback_prevention(self):
        d=reconcile(self.b,self.a,self.id)
        self.assertEqual((d.status,d.retained),("keep-local",self.b))
    def test_fork_retains_local(self):
        d=reconcile(self.b,self.c,self.id)
        self.assertEqual((d.status,d.retained),("fork-quarantine",self.b))
    def test_equal(self):
        self.assertEqual(reconcile(self.a,self.a,self.id).status,"equal")
    def test_wrong_expected_identity(self):
        with self.assertRaises(Invalid): reconcile(self.a,self.b,"00"*32)
    def test_invalid_received_encoding(self):
        with self.assertRaises(Invalid): reconcile(self.a,self.b+b"\n",self.id)
    def test_invalid_local_encoding(self):
        with self.assertRaises(Invalid): reconcile(self.a+b"\n",self.b,self.id)
    def test_actual_peer_exchange(self):
        with pair() as (a,b), ThreadPoolExecutor(max_workers=2) as ex:
            f=ex.submit(exchange_once,b,self.b,self.id,initiator=False)
            x=exchange_once(a,self.a,self.id,initiator=True)
            y=f.result(timeout=5)
            self.assertEqual((x.status,y.status),("adopt-extension","keep-local"))
            self.assertEqual(x.retained,y.retained)
    def test_actual_fork_exchange(self):
        with pair() as (a,b), ThreadPoolExecutor(max_workers=2) as ex:
            f=ex.submit(exchange_once,b,self.c,self.id,initiator=False)
            x=exchange_once(a,self.b,self.id,initiator=True)
            y=f.result(timeout=5)
            self.assertEqual((x.status,y.status),("fork-quarantine","fork-quarantine"))
    def test_oversize_frame(self):
        with pair() as (a,b):
            a.sendall(struct.pack("!I", MAX_BYTES+1))
            with self.assertRaises(Invalid): receive_frame(b)
    def test_truncated_frame(self):
        with pair() as (a,b):
            a.sendall(struct.pack("!I",20)+b"short")
            a.shutdown(socket.SHUT_WR)
            with self.assertRaises(Invalid): receive_frame(b)
    def test_empty_frame(self):
        with pair() as (a,b):
            a.sendall(struct.pack("!I",0))
            with self.assertRaises(Invalid): receive_frame(b)
            with self.assertRaises(Invalid): send_frame(a,b"")
    def test_timeout(self):
        with pair() as (a,b):
            with self.assertRaises(Invalid):
                exchange_once(a,self.a,self.id,initiator=True,timeout=0.05)

if __name__=="__main__": unittest.main()
