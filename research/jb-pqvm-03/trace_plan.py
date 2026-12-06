"""Finite transparent verification planner, independent of Bitcoin Script.

All state transitions use a synthetic deterministic relation. The caller
supplies authenticated trace states; the model does not implement a proof
system or a commitment-opening verifier.
"""
from dataclasses import dataclass
import hashlib
import math


@dataclass(frozen=True)
class Round:
    lo: int
    hi: int
    midpoint: int
    equal_at_midpoint: bool


def transition(i, state):
    if type(i) is not int or i < 0 or not isinstance(state, bytes) or len(state) != 32:
        raise ValueError("invalid step")
    return hashlib.sha256(b"PQVM03/trace/v1\x00" +
                          i.to_bytes(8, "big") + state).digest()


def reference_trace(initial, steps):
    if type(steps) is not int or steps < 1 or len(initial) != 32:
        raise ValueError("invalid trace size")
    result = [initial]
    for i in range(steps):
        result.append(transition(i, result[-1]))
    return tuple(result)


def verify_trace(trace):
    if len(trace) < 2 or any(not isinstance(s, bytes) or len(s) != 32 for s in trace):
        raise ValueError("invalid trace")
    return all(transition(i, a) == b for i, (a, b) in enumerate(zip(trace, trace[1:])))


def disputed_step(reference, candidate):
    """Locate an inconsistent transition given a common start and unequal end.

    The reference is checked locally. The candidate's states must be
    authenticated against the same committed claim before use in a protocol.
    A matching endpoint is outside this bisection game's preconditions.
    """
    if len(reference) != len(candidate) or not verify_trace(reference):
        raise ValueError("incompatible or invalid reference trace")
    if any(not isinstance(s, bytes) or len(s) != 32 for s in candidate):
        raise ValueError("invalid candidate state")
    if reference[0] != candidate[0] or reference[-1] == candidate[-1]:
        raise ValueError("requires shared start and disagreeing endpoint")
    lo, hi = 0, len(reference) - 1
    rounds = []
    while hi - lo > 1:
        mid = (lo + hi) // 2
        same = reference[mid] == candidate[mid]
        rounds.append(Round(lo, hi, mid, same))
        if same:
            lo = mid
        else:
            hi = mid
        assert reference[lo] == candidate[lo] and reference[hi] != candidate[hi]
    assert candidate[lo + 1] != transition(lo, candidate[lo])
    return lo, tuple(rounds)


def finite_tree_cost(depth, edge_vbytes=1254, sat_per_vbyte=4, edge_seconds=None):
    """Unmerged complete binary tree; illustrative constant-size edge model.

    Excludes funding, branching script growth, CPFP, abort paths, watcher
    delays, and alternate claim identities. Total template storage is not
    the on-chain cost. No actual signing or relay is performed.
    """
    if type(depth) is not int or not 0 <= depth <= 30:
        raise ValueError("depth outside finite planner range")
    if min(edge_vbytes, sat_per_vbyte) < 0 or (edge_seconds is not None and edge_seconds < 0):
        raise ValueError("negative cost")
    edges = 2 ** (depth + 1) - 2
    return {
        "depth": depth, "leaves": 2 ** depth,
        "presigned_edges": edges,
        "independent_edge_domains": edges,
        "path_edges": depth,
        "illustrative_path_vbytes": depth * edge_vbytes,
        "illustrative_path_fee_sats": depth * edge_vbytes * sat_per_vbyte,
        "serialized_vbyte_sum_proxy": edges * edge_vbytes,
        "serialized_vbyte_sum_is_not_storage_bytes": True,
        "illustrative_serial_setup_seconds":
            None if edge_seconds is None else edges * edge_seconds,
        "max_rounds_for_power_of_two_trace": depth,
        "production_ready": False,
    }
