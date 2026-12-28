"""Experimental single-exchange public-data peer transport.

No discovery, confidentiality, peer identity, freshness or global finality protocol.
The caller supplies an already trusted object ID and authenticated transport if needed.
"""
import socket
import struct
from time import monotonic
from dataclasses import dataclass
from .core import MAX_BYTES, Invalid, decode, verify, compare, require, matches, HEX64

@dataclass(frozen=True)
class PeerDecision:
    status: str
    retained: bytes
    local_head: str
    received_head: str

def _view(raw: bytes, expected: str):
    require(matches(expected, HEX64), "invalid expected object ID")
    bundle=decode(raw)
    view=verify(bundle)
    require(view.object_id==expected, "peer object's pinned identity mismatch")
    return bundle,view

def reconcile(local: bytes, received: bytes, expected_object: str) -> PeerDecision:
    a, av=_view(local, expected_object)
    b, bv=_view(received, expected_object)
    relation=compare(a,b)
    if relation=="a-ancestor": status,retained="adopt-extension",received
    elif relation=="b-ancestor": status,retained="keep-local",local
    elif relation=="equal": status,retained="equal",local
    elif relation=="fork-quarantine": status,retained="fork-quarantine",local
    else: raise Invalid("unrelated histories")
    return PeerDecision(status,retained,av.head,bv.head)

def _remaining(sock: socket.socket, deadline: float | None) -> None:
    if deadline is not None:
        remaining=deadline-monotonic()
        require(remaining>0, "exchange deadline exceeded")
        sock.settimeout(remaining)

def _read_exact(sock: socket.socket, n: int, deadline: float | None=None) -> bytes:
    out=bytearray()
    while len(out)<n:
        _remaining(sock,deadline)
        chunk=sock.recv(min(65536,n-len(out)))
        require(bool(chunk), "truncated frame")
        out.extend(chunk)
    return bytes(out)

def send_frame(sock: socket.socket, data: bytes, *, deadline: float | None=None) -> None:
    require(isinstance(data,bytes) and 0<len(data)<=MAX_BYTES, "invalid frame length")
    _remaining(sock,deadline)
    sock.sendall(struct.pack("!I",len(data))+data)

def receive_frame(sock: socket.socket, *, deadline: float | None=None) -> bytes:
    n=struct.unpack("!I",_read_exact(sock,4,deadline))[0]
    require(0<n<=MAX_BYTES,"invalid frame length")
    return _read_exact(sock,n,deadline)

def exchange_once(sock: socket.socket, local: bytes, expected_object: str,
                  *, initiator: bool, timeout: float=3.0) -> PeerDecision:
    """Pass a connected socket. Both peers validate; caller must close it after errors."""
    _view(local,expected_object)
    require(type(initiator) is bool and 0<timeout<=30,"invalid exchange parameters")
    previous=sock.gettimeout()
    # One monotonic budget covers the complete transport exchange, not each read.
    deadline=monotonic()+timeout
    try:
        if initiator:
            send_frame(sock,local,deadline=deadline)
            return reconcile(local, receive_frame(sock,deadline=deadline),expected_object)
        received=receive_frame(sock,deadline=deadline)
        decision=reconcile(local,received,expected_object)
        send_frame(sock,local,deadline=deadline)
        return decision
    except (TimeoutError, OSError) as e:
        raise Invalid("peer transport failed") from e
    finally:
        sock.settimeout(previous)
