"""HBS-14 Split Verifier: authenticates exact HBS14/v1 statements with real NIST FIPS 204
ML-DSA-44 owner grant provenance, actor signatures, and N=4/Q=3 committee quorum votes,
paired with independently verified Spartan-WHIR transition proof receipts.

Preserves the strict separation between:
  1. Transition validity (established by the Spartan-WHIR proof over HBS14/v1 R1CS),
  2. Actor & grant authorization (established externally by ML-DSA-44 signatures over exact statement),
  3. Authoritative root ordering & freshness (established by committee quorum certificates).
"""

import hashlib
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HBS11 = HERE.parent
ROOT = HBS11.parents[1]
EV = Path(os.environ.get("HBS_EV", str(ROOT.parent / "EspressoVM"))).resolve()

sys.path[:0] = [str(HBS11), str(EV / "src")]
import relation as rel  # independent host semantic oracle
from espressovm import pq_bft_disclosure as ev
from espressovm import pq_sigs as pq


def H(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def keypair(label: str):
    return pq.ml_dsa_44_keygen_from_seed(H(b"HBS14/split-verifier/key/" + label.encode()))


def sign_domain(sk: bytes, domain: bytes, payload: bytes) -> bytes:
    return pq.ml_dsa_44_sign(sk, domain + payload)


def verify_domain(pk: bytes, domain: bytes, payload: bytes, sig: bytes) -> bool:
    return bool(pq.ml_dsa_44_verify(pk, domain + payload, sig))


def verify_split_bundle(
    *,
    scope_wire: bytes,
    statement_hex: str,
    actor: int,
    expected_before_root: str,
    actual_before_root: str,
    proof_verified: bool,
    owner_pk: bytes,
    device_pk: bytes,
    grant_sig: bytes,
    actor_sig: bytes,
    committee_pks: dict,
    committee_votes: list,
    expected_n: int = 4,
    expected_q: int = 3,
    expected_epoch: int = 1,
) -> tuple[bool, str]:
    """Fail-closed split verifier combining transition proof, grant auth, actor auth, and ordering."""
    if not proof_verified:
        return False, "transition_proof_not_verified"
    if actual_before_root != expected_before_root:
        return False, "stale_or_mismatched_before_root"
    if actor not in (rel.DEVICE, rel.OWNER):
        return False, "invalid_actor"
    # 1. Verify owner grant provenance over exact scope wire
    if not verify_domain(owner_pk, b"HBS14/grant/v1\0", scope_wire, grant_sig):
        return False, "invalid_owner_grant_signature"
    # 2. Verify active actor's ML-DSA-44 signature over exact statement digest
    stmt_bytes = bytes.fromhex(statement_hex)
    expected_actor_pk = owner_pk if actor == rel.OWNER else device_pk
    if not verify_domain(expected_actor_pk, b"HBS14/actor-stmt/v1\0", stmt_bytes, actor_sig):
        return False, "invalid_actor_statement_signature"
    # 3. Verify committee ordering quorum over (epoch, statement)
    seen = set()
    valid_votes = 0
    order_msg = expected_epoch.to_bytes(8, "big") + stmt_bytes
    for vote in committee_votes:
        rid = str(vote.get("replica_id"))
        if rid in seen or rid not in committee_pks:
            return False, "duplicate_or_unknown_committee_voter"
        if vote.get("epoch") != expected_epoch:
            return False, "wrong_committee_epoch"
        if not verify_domain(
            committee_pks[rid],
            b"HBS14/order-vote/v1\0",
            order_msg,
            bytes.fromhex(vote["sig_hex"]),
        ):
            return False, "invalid_committee_vote_signature"
        seen.add(rid)
        valid_votes += 1
    if valid_votes < expected_q or len(committee_pks) != expected_n:
        return False, "insufficient_committee_quorum"
    return True, "ok"


def run(v1_receipt_path: Path, out_path: Path):
    assert __debug__, "assertions required"
    v1 = json.loads(v1_receipt_path.read_text(encoding="utf-8"))
    oracle = rel.run()

    # Cross-check exact oracle parity between relation.py and Spartan-WHIR v1 receipt
    assert v1["scope_wire_hex"] == oracle["scope_wire"]
    assert len(v1["sequential_transitions"]) == len(oracle["positive"]) == 3
    for prov_row, orac_row in zip(v1["sequential_transitions"], oracle["positive"]):
        assert prov_row["before_root"] == orac_row["before"]
        assert prov_row["after_root"] == orac_row["after"]
        assert prov_row["batch_digest"] == orac_row["batch"]
        assert prov_row["statement"] == orac_row["statement"]
        assert prov_row["actor"] == orac_row["actor"]
        assert prov_row["proof_100b_direct"]["verified"] is True
        assert prov_row["proof_116b_direct"]["verified"] is True

    # Provision deterministic synthetic ML-DSA-44 keys for owner, device, and N=4 committee
    owner_pk, owner_sk = keypair("owner")
    device_pk, device_sk = keypair("device")
    committee = {str(i): keypair(f"committee/{i}") for i in range(4)}
    committee_pks = {k: v[0] for k, v in committee.items()}

    scope_wire = bytes.fromhex(v1["scope_wire_hex"])
    t_grant_s = time.perf_counter()
    grant_sig = sign_domain(owner_sk, b"HBS14/grant/v1\0", scope_wire)
    grant_sign_ms = (time.perf_counter() - t_grant_s) * 1000.0

    # Verify sequential chain of 3 authenticated transitions
    expected_root = oracle["positive"][0]["before"]
    verified_steps = []
    saved_bundles = []

    for step in v1["sequential_transitions"]:
        stmt_hex = step["statement"]
        stmt_bytes = bytes.fromhex(stmt_hex)
        actor = step["actor"]
        actor_sk = owner_sk if actor == rel.OWNER else device_sk

        t0 = time.perf_counter()
        actor_sig = sign_domain(actor_sk, b"HBS14/actor-stmt/v1\0", stmt_bytes)
        actor_sign_ms = (time.perf_counter() - t0) * 1000.0

        order_msg = (1).to_bytes(8, "big") + stmt_bytes
        t1 = time.perf_counter()
        votes = [
            {
                "replica_id": str(i),
                "epoch": 1,
                "sig_hex": sign_domain(committee[str(i)][1], b"HBS14/order-vote/v1\0", order_msg).hex(),
            }
            for i in range(3)  # Q = 3 of N = 4
        ]
        quorum_sign_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        ok, reason = verify_split_bundle(
            scope_wire=scope_wire,
            statement_hex=stmt_hex,
            actor=actor,
            expected_before_root=expected_root,
            actual_before_root=step["before_root"],
            proof_verified=step["proof_100b_direct"]["verified"],
            owner_pk=owner_pk,
            device_pk=device_pk,
            grant_sig=grant_sig,
            actor_sig=actor_sig,
            committee_pks=committee_pks,
            committee_votes=votes,
        )
        split_verify_ms = (time.perf_counter() - t2) * 1000.0
        assert ok and reason == "ok", f"split verify failed: {reason}"

        bundle = dict(
            scope_wire=scope_wire,
            statement_hex=stmt_hex,
            actor=actor,
            expected_before_root=expected_root,
            actual_before_root=step["before_root"],
            proof_verified=True,
            owner_pk=owner_pk,
            device_pk=device_pk,
            grant_sig=grant_sig,
            actor_sig=actor_sig,
            committee_pks=committee_pks,
            committee_votes=votes,
        )
        saved_bundles.append(bundle)
        expected_root = step["after_root"]

        verified_steps.append(
            {
                "step": step["step"],
                "actor": actor,
                "statement": stmt_hex,
                "before_root": step["before_root"],
                "after_root": step["after_root"],
                "mldsa_grant_sig_bytes": len(grant_sig),
                "mldsa_actor_sig_bytes": len(actor_sig),
                "mldsa_quorum_votes_bytes": sum(len(bytes.fromhex(v["sig_hex"])) for v in votes),
                "actor_sign_ms": round(actor_sign_ms, 3),
                "quorum_sign_ms": round(quorum_sign_ms, 3),
                "split_auth_verify_ms": round(split_verify_ms, 3),
                "whir_100b_verify_ms": step["proof_100b_direct"]["verify_ms"],
                "whir_116b_verify_ms": step["proof_116b_direct"]["verify_ms"],
                "total_split_verify_100b_ms": round(split_verify_ms + step["proof_100b_direct"]["verify_ms"], 3),
                "verified": True,
            }
        )

    # Split-verifier negative controls
    b0 = saved_bundles[0]
    b2 = saved_bundles[2]
    neg_cases = {}

    def check_neg(name, **overrides):
        kw = dict(b0)
        kw.update(overrides)
        ok, reason = verify_split_bundle(**kw)
        assert not ok, f"split negative control unexpectedly passed: {name}"
        neg_cases[name] = {"rejected": True, "reason": reason}

    bad_grant = bytearray(b0["grant_sig"])
    bad_grant[0] ^= 1
    check_neg("invalid_owner_grant_sig", grant_sig=bytes(bad_grant))

    bad_actor = bytearray(b0["actor_sig"])
    bad_actor[0] ^= 1
    check_neg("forged_actor_sig", actor_sig=bytes(bad_actor))

    wrong_role_sig = sign_domain(owner_sk, b"HBS14/actor-stmt/v1\0", bytes.fromhex(b0["statement_hex"]))
    check_neg("wrong_actor_role_sig_owner_on_device_reserve", actor_sig=wrong_role_sig)

    wrong_dev_on_owner = sign_domain(device_sk, b"HBS14/actor-stmt/v1\0", bytes.fromhex(b2["statement_hex"]))
    ok_w, r_w = verify_split_bundle(**{**b2, "actor_sig": wrong_dev_on_owner})
    assert not ok_w
    neg_cases["wrong_actor_role_sig_device_on_owner_retire"] = {"rejected": True, "reason": r_w}

    check_neg("unverified_transition_proof_with_valid_auth", proof_verified=False)
    check_neg("stale_before_root_with_valid_auth", expected_before_root="00" * 32)
    check_neg("insufficient_committee_quorum", committee_votes=b0["committee_votes"][:2])
    check_neg("duplicate_committee_voter", committee_votes=[b0["committee_votes"][0]] * 3)
    check_neg(
        "wrong_committee_epoch",
        committee_votes=[dict(v, epoch=2) for v in b0["committee_votes"]],
    )
    check_neg("substituted_statement_from_step3", statement_hex=b2["statement_hex"])

    # Compare split verifier vs in-circuit WOTS authentication arm from v1 receipt
    in_circ = v1["in_circuit_auth_arm"]["transitions"]
    comparison = []
    for sp, ic, raw in zip(verified_steps, in_circ, v1["sequential_transitions"]):
        comparison.append(
            {
                "step": sp["step"],
                "batch_len": raw["batch_len"],
                "split_verifier": {
                    "constraints": raw["stats"]["constraints"],
                    "whir_prove_100b_ms": raw["proof_100b_direct"]["prove_ms"],
                    "whir_verify_100b_ms": raw["proof_100b_direct"]["verify_ms"],
                    "external_mldsa_verify_ms": sp["split_auth_verify_ms"],
                    "total_verify_100b_ms": sp["total_split_verify_100b_ms"],
                    "whir_proof_bytes": raw["proof_100b_direct"]["proof_bytes_bincode"],
                    "auth_bytes_grant_actor_quorum": sp["mldsa_grant_sig_bytes"]
                    + sp["mldsa_actor_sig_bytes"]
                    + sp["mldsa_quorum_votes_bytes"],
                },
                "in_circuit_wots_arm": {
                    "constraints": ic["stats"]["constraints"],
                    "delta_constraints": ic["stats"]["constraints"] - raw["stats"]["constraints"],
                    "whir_prove_100b_ms": ic["proof_100b_direct"]["prove_ms"],
                    "whir_verify_100b_ms": ic["proof_100b_direct"]["verify_ms"],
                    "whir_proof_bytes": ic["proof_100b_direct"]["proof_bytes_bincode"],
                    "forged_wots_rejected": ic["forged_wots_rejected"],
                    "wrong_actor_key_rejected": ic["wrong_actor_key_rejected"],
                },
            }
        )

    receipt = {
        "schema": "hbs14-split-verifier-receipt",
        "auth_scheme": "ML-DSA-44 (NIST FIPS 204, pk=1312B, sig=2420B)",
        "committee_config": {"n": 4, "q": 3, "f": 1, "epoch": 1},
        "grant_sign_ms": round(grant_sign_ms, 3),
        "sequential_verified_steps": verified_steps,
        "negative_controls_count": len(neg_cases),
        "negative_controls": neg_cases,
        "split_vs_in_circuit_comparison": comparison,
        "scope_note": "Split verifier validates ML-DSA-44 grant provenance, actor signature, and committee ordering quorum over the exact SHA-256 statement digest proved by Spartan-WHIR. Ordering authority and DA remain external to the transition proof.",
    }
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Split verifier PASS: 3 sequential steps verified, {len(neg_cases)}/{len(neg_cases)} negative controls rejected.")


if __name__ == "__main__":
    v1_path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "receipts/hbs14-v1-receipt.json"
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "receipts/split-verifier-receipt.json"
    run(v1_path, out_path)
