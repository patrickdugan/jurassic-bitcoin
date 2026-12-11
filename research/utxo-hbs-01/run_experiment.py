"""Write a deterministic synthetic authorization and disclosure receipt."""
import json
from dataclasses import replace
from pathlib import Path
from model import (Chain, Coin, FixtureTree, Ledger, Signer, SigningError,
                   example_tx, exposed_secrets, forge, verify)


def experiment():
    tree = FixtureTree(slots=16)
    attacker = FixtureTree(b"public-attacker-fixture", slots=1)
    target = example_tx(100, "attacker", attacker.root.hex())
    disclosures = [(example_tx(i), tree.raw_sign(example_tx(i), 0)) for i in range(16)]
    forged = forge(disclosures, target, tree.root)
    assert forged is not None
    chain = Chain({"funding:0": Coin(target.network, tree.root, 100000)})
    accepted = chain.accept(target, forged)
    honest_rejected = not chain.accept(*disclosures[0])
    child = replace(example_tx(outpoint=f"{target.txid()}:0"), input_amount=98900,
                    outputs=(replace(target.outputs[0], amount=98000),))
    attacker_child_accepted = chain.accept(child, Signer(attacker, Ledger()).sign(child))
    ledger = Ledger()
    signer = Signer(tree, ledger)
    guarded = [(example_tx(i), signer.sign(example_tx(i))) for i in range(16)]
    controls = [forge([d], target, tree.root) is None for d in guarded]
    try:
        signer.sign(example_tx(16))
        exhausted = False
    except SigningError:
        exhausted = True
    assert accepted and honest_rejected and attacker_child_accepted and all(controls) and exhausted
    return {
        "experiment": "UTXO-HBS-01", "date": "2026-12-11",
        "status": "executed_synthetic_state_machine",
        "primitive": {"name": "educational Lamport OTS", "hash": "SHA-256",
                      "digest_bits": 256, "secret_bytes": 32, "signature_bytes": 8192,
                      "public_key_bytes": 16384, "merkle_node_bytes": 32,
                      "fixture_seed_public": True, "slots": 16},
        "unsafe_chain_only_policy": {
            "conflicting_signatures_exposed": len(disclosures), "leaf_indices": [0],
            "revealed_secret_choices": len(exposed_secrets(disclosures, tree.root)),
            "total_secret_choices": 512, "target_previously_signed": False,
            "target_successor_root_controlled_by_attacker": True,
            "attacker_successfully_spent_stolen_output": attacker_child_accepted,
            "forgery_uses_only_public_transcripts": True,
            "forged_authorization_verifies": verify(target, forged, tree.root),
            "forged_spend_accepted_as_first_spend": accepted,
            "subsequent_honest_spend_rejected_as_conflict": honest_rejected,
            "target_txid": target.txid(), "root_commitment": tree.root.hex()},
        "guarded_policy": {
            "distinct_messages": 16, "distinct_leaves": len({w.slot for _, w in guarded}),
            "single_leaf_recombination_controls_rejected": sum(controls),
            "single_leaf_recombination_controls_total": len(controls),
            "budget_exhaustion_refused": exhausted,
            "cached_retry_is_byte_identical": signer.sign(example_tx()).wire() == guarded[0][1].wire(),
            "burned_leaf_count": len(ledger.burned)},
        "scope": {
            "bitcoin_core_executed": False, "shrincs_implemented": False,
            "stateless_recovery_implemented": False, "physical_rollback_resistance_tested": False,
            "signing_ledger": "ideal shared atomic irreversible service",
            "reorg_model": "one-step synthetic rollback; descendant undo unimplemented",
            "allocation_model": "sequential calls to the ideal shared service; no concurrency stress test",
            "claim": "reproduced disclosure failure and fixture controls; no security proof",
            "size_warning": "Lamport fixture sizes do not estimate SHRINCS or deployment costs"}}


if __name__ == "__main__":
    result = experiment()
    output = Path(__file__).with_name("results.json")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
