"""Exact constant-sum codebook arithmetic; this module proves no signature security.

Counts, probabilities and chain steps are mathematical fixtures. Wire projections
retain HBS02's 16-byte nodes and two-byte grind counter under a changed parameter
set. They do not instantiate the golf scheme or modify the pinned SHRINCS signer.
"""
import argparse
from fractions import Fraction
from functools import lru_cache
import json
import math
from pathlib import Path

UPSTREAM_PIN = "4a01ad55578d83931ffa4b29f6a8931691725a12"
GOLF_PIN = "37d62fe56ff01637edbed77731c43916ed240058"
GOLF_LAYERS = (
    (21, 54, 444, 3932138059078085353945536883126920),
    (22, 43, 400, 3375594372784055822939621682083396),
    (21, 54, 444, 3932138059078085353945536883126920),
    (22, 43, 399, 3314937321959258818499682779276580),
)
GOLF_SKIP_COUNTS = (3904133796984096631450854097079323,
                    3329878497838854655930207939266466,
                    3904133796984096631450854097079323,
                    3269656894528854493300944412468903)


def validate_dimensions(chains, radix):
    if type(chains) is not int or not 0 <= chains <= 64:
        raise ValueError("chain count outside the bounded experiment")
    if type(radix) is not int or not 2 <= radix <= 256:
        raise ValueError("radix outside the bounded experiment")


@lru_cache(maxsize=64)
def rank_counts(chains, radix):
    """Coefficients of (1+x+...+x^(radix-1))**chains, by sliding windows."""
    validate_dimensions(chains, radix)
    row = (1,)
    for _ in range(chains):
        out, window = [], 0
        for total in range(len(row) + radix - 1):
            if total < len(row):
                window += row[total]
            if 0 <= total - radix < len(row):
                window -= row[total - radix]
            out.append(window)
        row = tuple(out)
    return row


def coefficient_inclusion_exclusion(chains, radix, total):
    """Independent exact coefficient formula, used to cross-check the dynamic count."""
    validate_dimensions(chains, radix)
    if type(total) is not int:
        raise ValueError("sum must be an integer")
    if total < 0 or total > chains * (radix - 1):
        return 0
    if chains == 0:
        return int(total == 0)
    return sum((-1) ** j * math.comb(chains, j)
               * math.comb(total - j * radix + chains - 1, chains - 1)
               for j in range(min(chains, total // radix) + 1))


def wire_size(chains, depth):
    """Conditional HBS02 encoding with altered chain count and unchanged metadata."""
    if type(chains) is not int or chains < 1 or type(depth) is not int or not 1 <= depth <= 64:
        raise ValueError("positive chains and supported nonzero tree depth required")
    return 19 + 16 * chains + (min(depth, 64) + 7) // 8 + 16 * depth


def fraction_record(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def probability_record(valid, population, attempts=65536):
    if not 0 < valid < population or type(attempts) is not int or attempts < 1:
        raise ValueError("nontrivial acceptance probability and positive attempts required")
    p = Fraction(valid, population)
    return {
        "acceptance_probability_exact": fraction_record(p),
        "expected_independent_draws_exact": fraction_record(1 / p),
        "expected_independent_draws": round(float(1 / p), 9),
        "log2_expected_independent_draws": round(math.log2(population) - math.log2(valid), 9),
        "attempts": attempts,
        "failure_log2": round(attempts * math.log1p(-float(p)) / math.log(2), 9),
        "success_union_bound_log2": round(min(0, math.log2(attempts) + math.log2(valid)
                                               - math.log2(population)), 9),
        "model": "Independent uniform word draws; exact probability is (1-p)**attempts.",
    }


def uniform_profile(chains, radix, target=None):
    row = rank_counts(chains, radix)
    if target is None:
        target = (chains * (radix - 1) + 1) // 2
    if type(target) is not int or not 0 <= target < len(row):
        raise ValueError("target outside codebook")
    valid = row[target]
    assert valid == coefficient_inclusion_exclusion(chains, radix, target)
    return {
        "chains": chains, "radix": radix, "target_sum": target,
        "codebook_count_decimal": str(valid),
        "codebook_log2_cardinality": round(math.log2(valid), 9),
        "maximum_rank_count_decimal": str(max(row)),
        "maximum_rank_log2_cardinality": round(math.log2(max(row)), 9),
        "is_maximum_rank": valid == max(row),
        "uniform_word_count_decimal": str(radix ** chains),
        "chain_payload_bytes_if_16_byte_nodes": 16 * chains,
        "signature_bytes_if_hbs02_format_depth4": wire_size(chains, 4),
        "signature_bytes_if_hbs02_format_depth6": wire_size(chains, 6),
        "signing_chain_steps": target,
        "verification_chain_steps": chains * (radix - 1) - target,
        "public_key_chain_steps": chains * (radix - 1),
        "grinding": probability_record(valid, radix ** chains),
    }


def digest128_profile(chain_bits):
    """Upstream parameter-tool mapping: 128 bits with a padded final digit.

    When b does not divide 128, the final digit runs through multiples of
    2**pad_bits. Treating all L digits as independent full-width values would
    overstate the reachable codebook.
    """
    if type(chain_bits) is not int or not 4 <= chain_bits <= 8:
        raise ValueError("the experiment sweeps four through eight bits")
    chains = (128 + chain_bits - 1) // chain_bits
    radix = 1 << chain_bits
    tail_bits = 128 - (chains - 1) * chain_bits
    pad_bits = chain_bits - tail_bits
    last_values = tuple(i << pad_bits for i in range(1 << tail_bits))
    target = ((chains - 1) * (radix - 1) + last_values[-1] + 1) // 2
    prefix = rank_counts(chains - 1, radix)
    valid = sum(prefix[target - d] for d in last_values if 0 <= target - d < len(prefix))
    assert valid == sum(coefficient_inclusion_exclusion(chains - 1, radix, target - d)
                        for d in last_values)
    return {
        "chain_bits": chain_bits, "chains": chains, "radix": radix,
        "last_digit_bits": tail_bits, "last_digit_pad_bits": pad_bits,
        "target_sum": target, "digest_bits": 128,
        "codebook_count_decimal": str(valid),
        "codebook_log2_cardinality": round(math.log2(valid), 9),
        "chain_payload_bytes_if_16_byte_nodes": 16 * chains,
        "signature_bytes_if_hbs02_format_depth4": wire_size(chains, 4),
        "signature_bytes_if_hbs02_format_depth6": wire_size(chains, 6),
        "signing_chain_steps": target,
        "verification_chain_steps": chains * (radix - 1) - target,
        "public_key_chain_steps": chains * (radix - 1),
        "grinding": probability_record(valid, 1 << 128),
    }


def run_receipt():
    grid = [(32, 16), (26, 32), (22, 64), (19, 128), (16, 256),
            (18, 16), (20, 16), (21, 16), (22, 16), (18, 128),
            (20, 64), (21, 64), (20, 128), (21, 54), (22, 43)]
    profiles = [uniform_profile(*parameters) for parameters in grid]
    golf = []
    for layer, (chains, radix, target, declared_count) in enumerate(GOLF_LAYERS):
        profile = uniform_profile(chains, radix, target)
        reproduced = int(profile["codebook_count_decimal"]) == declared_count
        if not reproduced:
            raise AssertionError("golf source coefficient did not reproduce")
        golf.append({"layer": layer, **profile, "source_count_reproduced": reproduced,
                     "count_scope": "Full N_HTX fixed-sum set; actual signer applies skipOK and searches alternate tree roots.",
                     "declared_skip_subset_count_decimal": str(GOLF_SKIP_COUNTS[layer]),
                     "golf_signing_probability_measured": False})
    baseline = int(profiles[0]["codebook_count_decimal"])
    comparisons = [{"chains": length,
                    "radix": 16,
                    "maximum_codebook_count_decimal": str(max(rank_counts(length, 16))),
                    "maximum_codebook_log2_cardinality": round(math.log2(max(rank_counts(length, 16))), 9),
                    "can_match_baseline_rank_cardinality": max(rank_counts(length, 16)) >= baseline,
                    "grind_if_omitted_digest_bits_are_required_zero":
                        probability_record(max(rank_counts(length, 16)), 1 << 128)}
                   for length in (18, 20, 21, 22)]
    return {
        "experiment": "UTXO-HBS-03 exact codebook frontier", "status": "PASS",
        "upstream_commit": UPSTREAM_PIN, "golf_commit": GOLF_PIN,
        "uniform_profiles": profiles, "digest128_profiles": [digest128_profile(b) for b in range(4, 9)],
        "golf_declared_layers": golf, "same_radix_reduction_controls": comparisons,
        "source_observations": {
            "golf_declared_signature_bytes": 2758,
            "golf_declared_verification_cycles": 551600,
            "golf_acceptance_rerun": False,
            "golf_security_contract": "Classical single-user shared ROM; Pr[win and all-game calls<=Q] <= Q/2**127; lifetime2**40.",
            "golf_node_representation": "129-bit Node with restricted radices, matched siblings and mixed-radix wire packing.",
            "portable_component": "Exact counts and constant-sum antichain structure.",
        },
        "scope": [
            "Integer coefficients independently cross-checked; no changed signature primitive executed.",
            "log2(codebook size) measures encoding cardinality and is not a concrete security claim.",
            "Grinding probability assumes independent uniform draws in the stated domain; mapper and bias analysis remain obligations.",
            "Chain-step counts exclude PRFs, digest generation, public-key compression and Merkle authentication.",
            "Wire projections assume16-byte nodes and unchanged HBS02 overhead; golf's129-bit packed nodes require their own format.",
            "Additional honest grinding does not automatically add security bits; an entire adversarial game reduction is required.",
            "Quantum, multi-user, many-key and lifetime security reductions remain open for changed parameters.",
        ],
        "sources": [
            "https://github.com/SHRINCS/shrincs-bip/blob/" + UPSTREAM_PIN + "/impl/meta/stateful_params.py",
            "https://github.com/SHRINCS/shrincs-bip/blob/" + UPSTREAM_PIN + "/impl/shrincs.py",
            "https://github.com/patrickdugan/shrincs.golf/blob/" + GOLF_PIN + "/submission/ShrincsGolfCandidate/Match/SkelParams.lean",
            "https://github.com/patrickdugan/shrincs.golf/blob/" + GOLF_PIN + "/RULES.md",
            "https://eprint.iacr.org/2023/850",
            "https://eprint.iacr.org/2022/778",
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    receipt = run_receipt()
    serialized = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(serialized)
    else:
        print(serialized, end="")
