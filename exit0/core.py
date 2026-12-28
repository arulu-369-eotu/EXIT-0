"""EXIT/0 alpha reference codec and state machine. Public-data research only."""
from __future__ import annotations
import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FORMAT = "exit0/bundle/1"
DOMAIN = b"EXIT0-EVENT-V1\x00"
MAX_BYTES = 1_048_576
MAX_EVENTS = 256
MAX_FIELDS = 64
MAX_DELEGATES = 64
MAX_VALUE = 512
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
FIELD = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

class Invalid(ValueError):
    """Malformed or unauthorized object history."""

def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Invalid(reason)

def ascii_string(s: Any) -> bool:
    return isinstance(s, str) and all(32 <= ord(c) <= 126 for c in s)

def check_tree(x: Any, depth: int = 0) -> None:
    require(depth <= 12, "too deep")
    if type(x) is str:
        require(ascii_string(x), "non-printable/non-ASCII string")
    elif type(x) is int:
        require(0 <= x <= 2**53 - 1, "integer outside wire range")
    elif type(x) is list:
        require(len(x) <= MAX_EVENTS, "array too long")
        for y in x: check_tree(y, depth + 1)
    elif type(x) is dict:
        require(len(x) <= MAX_FIELDS, "object too wide")
        for k, v in x.items():
            require(type(k) is str and ascii_string(k), "invalid key")
            check_tree(v, depth + 1)
    else:
        raise Invalid("unsupported JSON value")

def canonical(x: Any) -> bytes:
    check_tree(x)
    return json.dumps(x, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")

def unique_object(pairs: list[tuple[str, Any]]) -> dict:
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate key")
        out[k] = v
    return out

def decode(raw: bytes) -> dict:
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "invalid wire length")
    try:
        x = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object,
                       parse_constant=lambda v: (_ for _ in ()).throw(Invalid("non-JSON constant")))
        require(canonical(x) == raw, "noncanonical encoding")
        require(type(x) is dict, "bundle must be an object")
        return x
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise Invalid("malformed wire encoding") from e

def fields(x: Any, required: set[str]) -> None:
    require(type(x) is dict and set(x) == required, "unexpected or missing fields")

def matches(x: Any, pattern: re.Pattern) -> bool:
    return type(x) is str and pattern.fullmatch(x) is not None

def valid_value(x: Any) -> bool:
    return ascii_string(x) and len(x) <= MAX_VALUE

def pubkey(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

def sign(key: Ed25519PrivateKey, body: dict) -> dict:
    require(body.get("actor") == pubkey(key), "signer/actor mismatch")
    return {"body": body, "sig": key.sign(DOMAIN + canonical(body)).hex()}

def event_id(event: dict) -> str:
    return hashlib.sha256(canonical(event)).hexdigest()

def verify_signature(event: dict) -> dict:
    fields(event, {"body", "sig"})
    b = event["body"]
    require(type(b) is dict, "body must be object")
    require(matches(b.get("actor"), HEX64), "invalid actor")
    require(matches(event["sig"], HEX128), "invalid signature encoding")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(b["actor"])).verify(
            bytes.fromhex(event["sig"]), DOMAIN + canonical(b))
    except (InvalidSignature, ValueError) as e:
        raise Invalid("signature verification failed") from e
    return b

@dataclass
class View:
    object_id: str
    head: str
    owner: str
    state: dict[str, str]
    grants: dict[str, list[str]]
    history: list[str]

def verify(bundle: dict) -> View:
    require(len(canonical(bundle)) <= MAX_BYTES, "bundle too large")
    fields(bundle, {"format", "events"})
    require(bundle["format"] == FORMAT, "unsupported format")
    events = bundle["events"]
    require(type(events) is list and 1 <= len(events) <= MAX_EVENTS, "invalid event count")
    b = verify_signature(events[0])
    fields(b, {"v", "kind", "actor", "nonce", "state"})
    require(type(b["v"]) is int and b["v"] == 1 and b["kind"] == "genesis", "invalid genesis")
    require(matches(b["nonce"], HEX64), "invalid genesis nonce")
    state = b["state"]
    require(type(state) is dict and len(state) <= MAX_FIELDS, "invalid initial state")
    require(all(matches(k, FIELD) and valid_value(v) for k, v in state.items()), "invalid state field")
    state = dict(state)
    owner = b["actor"]
    obj = event_id(events[0])
    history = [obj]
    grants: dict[str, list[str]] = {}
    common = {"v", "kind", "actor", "object", "parent", "n"}
    for n, event in enumerate(events[1:], 1):
        b = verify_signature(event)
        kind = b.get("kind")
        extras = {"set": {"key", "value"}, "grant": {"delegate", "keys"}, "revoke": {"delegate"}}
        require(type(kind) is str and kind in extras, "unsupported operation")
        fields(b, common | extras[kind])
        require(type(b["v"]) is int and b["v"] == 1 and type(b["n"]) is int and b["n"] == n, "bad sequence")
        require(b["object"] == obj and b["parent"] == history[-1], "object/parent mismatch")
        actor = b["actor"]
        if kind == "set":
            k, v = b["key"], b["value"]
            require(matches(k, FIELD) and valid_value(v), "invalid set")
            require(actor == owner or k in grants.get(actor, []), "set not authorized")
            require(k in state or len(state) < MAX_FIELDS, "state limit")
            state[k] = v
        else:
            require(actor == owner, "only owner may administer grants")
            d = b["delegate"]
            require(matches(d, HEX64) and d != owner, "invalid delegate")
            if kind == "grant":
                keys = b["keys"]
                require(type(keys) is list and 1 <= len(keys) <= MAX_FIELDS
                        and all(matches(k, FIELD) for k in keys), "invalid keys")
                require(keys == sorted(set(keys)), "keys must be unique and sorted")
                require(d in grants or len(grants) < MAX_DELEGATES, "delegate limit")
                grants[d] = list(keys)
            else:
                require(d in grants, "delegate not active")
                del grants[d]
        history.append(event_id(event))
    return View(obj, history[-1], owner, state, grants, history)

def genesis(key: Ed25519PrivateKey, state: dict[str, str], nonce: str | None = None) -> dict:
    b = {"v": 1, "kind": "genesis", "actor": pubkey(key),
         "nonce": secrets.token_hex(32) if nonce is None else nonce, "state": dict(state)}
    bundle = {"format": FORMAT, "events": [sign(key, b)]}
    verify(bundle)
    return bundle

def append(bundle: dict, signing_key: Ed25519PrivateKey, kind: str, **kwargs: Any) -> dict:
    view = verify(bundle)
    require(set(kwargs).isdisjoint({"v", "kind", "actor", "object", "parent", "n"}), "reserved field")
    body = {"v": 1, "kind": kind, "actor": pubkey(signing_key), "object": view.object_id,
            "parent": view.head, "n": len(view.history), **kwargs}
    candidate = {"format": FORMAT, "events": [*bundle["events"], sign(signing_key, body)]}
    verify(candidate)
    # Return a new fully detached canonical object; no aliasing into original history.
    return decode(canonical(candidate))

def compare(a: dict, b: dict) -> str:
    x, y = verify(a), verify(b)
    if x.object_id != y.object_id: return "different-object"
    if x.history == y.history: return "equal"
    if x.history == y.history[:len(x.history)]: return "a-ancestor"
    if y.history == x.history[:len(y.history)]: return "b-ancestor"
    return "fork-quarantine"
