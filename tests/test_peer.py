import socket, struct, unittest
from contextlib import contextmanager
from unittest.mock import patch, Mock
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

    def test_absolute_frame_deadline(self):
        # A peer can make incremental progress without receiving a fresh time budget.
        fake=Mock()
        fake.recv.side_effect=[struct.pack("!I",3),b"a",b"b"]
        with patch("exit0.peer.monotonic",side_effect=[1.0,1.3,1.6,2.1]):
            with self.assertRaisesRegex(Invalid,"deadline"):
                receive_frame(fake,deadline=2.0)
        self.assertEqual(fake.recv.call_count,3)
        self.assertAlmostEqual(fake.settimeout.call_args_list[0].args[0],1.0)
        self.assertAlmostEqual(fake.settimeout.call_args_list[2].args[0],0.4)

    def test_expired_send_budget(self):
        fake=Mock()
        with patch("exit0.peer.monotonic",return_value=4.0):
            with self.assertRaisesRegex(Invalid,"deadline"):
                send_frame(fake,self.a,deadline=4.0)
        fake.sendall.assert_not_called()

    def test_restores_socket_timeout(self):
        with pair() as (a,b):
            a.settimeout(7.0)
            with self.assertRaises(Invalid):
                exchange_once(a,self.a,self.id,initiator=True,timeout=0.05)
            self.assertEqual(a.gettimeout(),7.0)

if __name__=="__main__": unittest.main()
