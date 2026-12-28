"""Exit challenge validator: proves a specified signed continuation, not host absence."""
from dataclasses import dataclass
from .core import Invalid, compare, verify, require

@dataclass(frozen=True)
class Receipt:
    object_id: str
    before_head: str
    after_head: str
    challenge: str
    actor: str

def check_continuation(before: dict, after: dict, challenge: str, expected_actor: str,
                       pinned_object: str, pinned_head: str) -> Receipt:
    prior, next_view = verify(before), verify(after)
    require(isinstance(challenge,str) and len(challenge) == 64 and all(c in "0123456789abcdef" for c in challenge),
            "challenge must be 32-byte lowercase hex")
    require(prior.object_id == pinned_object and prior.head == pinned_head, "pinned anchor mismatch")
    require(compare(before, after) == "a-ancestor", "continuation is not a valid extension")
    require(len(next_view.history) == len(prior.history) + 1, "must extend by exactly one event")
    event = after["events"][-1]["body"]
    require(event["kind"] == "set" and event["actor"] == expected_actor
            and event["key"] == "exit.challenge" and event["value"] == challenge,
            "challenge response mismatch")
    return Receipt(prior.object_id, prior.head, next_view.head, challenge, expected_actor)
