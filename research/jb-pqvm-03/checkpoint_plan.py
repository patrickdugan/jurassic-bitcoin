"""Checkpointed deterministic verification and conditional graph accounting.

Only synthetic transparent replay is implemented. A manifest must be pinned
by an independent application policy. Neither hash commitments nor local
replay are automatically enforced by Bitcoin. No signing or networking.
"""
from dataclasses import dataclass
import hashlib
import json

from trace_plan import transition, verify_trace

PROGRAM_ID = hashlib.sha256(b"PQVM03/trace/v1 synthetic indexed transition").digest()


def sha(data):
    return hashlib.sha256(data).digest()


def state_bytes(s):
    return isinstance(s, bytes) and len(s) == 32


def trace_shape(trace):
    if len(trace) < 2 or any(not state_bytes(s) for s in trace):
        raise ValueError("invalid trace shape")


def boundaries(n, size):
    if type(n) is not int or type(size) is not int or n < 1 or size < 1:
        raise ValueError("positive integer dimensions required")
    return tuple(range(0, n, size)) + (n,)


def trace_digest(trace):
    trace_shape(trace)
    return sha(b"PQVM03/full-trace/v1\x00" +
               len(trace).to_bytes(8, "big") + b"".join(trace))


@dataclass(frozen=True)
class Manifest:
    deployment: str
    claim: str
    program: bytes
    steps: int
    initial: bytes
    final: bytes
    trace_root: bytes

    def identity(self):
        if any(not isinstance(s, str) or not s or len(s) > 256
               for s in (self.deployment, self.claim)):
            raise ValueError("invalid claim scope")
        if type(self.steps) is not int or self.steps < 1:
            raise ValueError("invalid step count")
        if any(not state_bytes(s) for s in
               (self.program, self.initial, self.final, self.trace_root)):
            raise ValueError("invalid manifest commitment")
        data = json.dumps({
            "deployment": self.deployment, "claim": self.claim,
            "program": self.program.hex(), "steps": self.steps,
            "initial": self.initial.hex(), "final": self.final.hex(),
            "trace_root": self.trace_root.hex(),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return sha(b"PQVM03/checkpoint-manifest/v1\x00" + data.encode("ascii"))


def make_manifest(deployment, claim, trace):
    """Commit to a candidate trace. Commitment creation does not validate it."""
    trace_shape(trace)
    return Manifest(deployment, claim, PROGRAM_ID, len(trace)-1,
                    trace[0], trace[-1], trace_digest(trace))


@dataclass(frozen=True)
class SegmentReplay:
    manifest_id: bytes
    start: int
    states: tuple


def segment_replays(manifest, trace, size):
    """Generate untrusted replay data, even for an invalid trace."""
    b = boundaries(manifest.steps, size)
    if len(trace) != manifest.steps + 1:
        raise ValueError("trace length mismatch")
    mid = manifest.identity()
    return tuple(SegmentReplay(mid, a, tuple(trace[a:z+1]))
                 for a, z in zip(b, b[1:]))


def verify_partition(pinned_manifest, replays):
    """Validate all transitions and continuity under a caller-pinned manifest.

    This is full transparent local replay. It is not a succinct certificate,
    a cryptographic reduction, or an on-chain authorization interface.
    """
    mid = pinned_manifest.identity()
    if pinned_manifest.program != PROGRAM_ID:
        raise ValueError("wrong program")
    at, last = 0, pinned_manifest.initial
    assembled = [last]
    segment_count = 0
    for replay in replays:
        if not isinstance(replay, SegmentReplay) or replay.manifest_id != mid:
            raise ValueError("wrong manifest identity")
        if type(replay.start) is not int or replay.start != at:
            raise ValueError("gap, overlap, or reordered segment")
        trace_shape(replay.states)
        if replay.states[0] != last:
            raise ValueError("checkpoint discontinuity")
        end = at + len(replay.states) - 1
        if end > pinned_manifest.steps:
            raise ValueError("segment exceeds manifest")
        for i, (a, b) in enumerate(zip(replay.states, replay.states[1:]), at):
            if transition(i, a) != b:
                raise ValueError("invalid indexed transition")
        assembled.extend(replay.states[1:])
        at, last = end, replay.states[-1]
        segment_count += 1
    if at != pinned_manifest.steps or last != pinned_manifest.final:
        raise ValueError("incomplete or incorrect terminal state")
    if trace_digest(assembled) != pinned_manifest.trace_root:
        raise ValueError("trace commitment mismatch")
    return {"valid": True, "segments": segment_count, "steps_replayed": at,
            "manifest_id": mid.hex(), "scope": "full transparent local replay"}


def locate_disagreement(reference, candidate, segment_size):
    """Coarse-to-fine endpoint bisection.

    Candidate state authentication is an external prerequisite. A valid
    reference and a shared initial state with unequal final states are
    required. This game does not certify a trace whose endpoint agrees.
    """
    trace_shape(reference)
    trace_shape(candidate)
    if len(reference) != len(candidate) or not verify_trace(reference):
        raise ValueError("invalid reference or incompatible trace")
    if reference[0] != candidate[0] or reference[-1] == candidate[-1]:
        raise ValueError("requires common start and disagreeing end")
    b = boundaries(len(reference)-1, segment_size)
    lo, hi, coarse = 0, len(b)-1, 0
    while hi-lo > 1:
        mid = (lo+hi)//2
        if reference[b[mid]] == candidate[b[mid]]:
            lo = mid
        else:
            hi = mid
        coarse += 1
    segment = lo
    left, right, local = b[lo], b[hi], 0
    while right-left > 1:
        mid = (left+right)//2
        if reference[mid] == candidate[mid]:
            left = mid
        else:
            right = mid
        local += 1
    assert reference[left] == candidate[left]
    assert reference[right] != candidate[right]
    assert transition(left, candidate[left]) != candidate[right]
    return {"segment": segment, "step": left,
            "coarse_rounds": coarse, "local_rounds": local,
            "total_rounds": coarse+local}


def ceil_log2(n):
    return (n-1).bit_length() if n > 0 else 0


def tree_edges(n):
    return max(0, 2*n-2)


def graph_cost(n, segment_size, independently_certified=()):
    """Count selection and local trees; ignore terminal, timeout, fee edges.

    Certified segments may be removed only if their correctness is
    independently enforceable, with the exact scope and checkpoints fixed
    before graph construction. This argument names an assumption; passing
    indices does not prove that assumption.
    """
    b = boundaries(n, segment_size)
    lengths = [z-a for a, z in zip(b, b[1:])]
    removed = tuple(independently_certified)
    if any(type(i) is not int or not 0 <= i < len(lengths) for i in removed):
        raise ValueError("invalid certified segment index")
    if len(set(removed)) != len(removed):
        raise ValueError("duplicate certified segment index")
    active = [v for i, v in enumerate(lengths) if i not in set(removed)]
    m, r = len(lengths), len(active)
    local = sum(tree_edges(v) for v in active)
    selection = tree_edges(r)
    direct_selection = r if r > 1 else 0
    return {
        "steps": n, "segments": m, "segment_size": segment_size,
        "independently_certified_segments_assumed": m-r,
        "remaining_disputed_steps": sum(active), "active_segments": r,
        "flat_edges": tree_edges(n), "binary_selection_edges": selection,
        "local_edges": local,
        "binary_hierarchy_edges": selection+local,
        "direct_fanout_edges_if_enforceable": direct_selection+local,
        "local_edges_if_independently_routable": local,
        "flat_round_bound": ceil_log2(n),
        "binary_selection_round_bound": ceil_log2(r),
        "local_round_bound": ceil_log2(max(active, default=0)),
        "hierarchical_round_bound": ceil_log2(r)+ceil_log2(max(active, default=0)),
        "scope": "conditional accounting; no native selection or certificate enforcement",
    }


if __name__ == "__main__":
    print(json.dumps({
        "schema": "jb-pqvm03-checkpoint-cost-v1",
        "rows": [graph_cost(1024, size) for size in (1, 8, 16, 32, 64, 128, 256, 1024)],
        "conditional_partial_certification": graph_cost(1024, 32, range(24)),
        "conditional_full_certification": graph_cost(1024, 32, range(32)),
    }, indent=2))
