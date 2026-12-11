#!/usr/bin/env python3
"""Execute experimental SHRINCS chain-width profiles in isolated modules.

Only WOTS_C_CHAIN_BITS changes in the loaded source. This is a changed-parameter
cryptographic experiment with public fixtures; security approval, signing-state
allocation and native Bitcoin support are outside its scope.
"""
import argparse
from dataclasses import dataclass
import difflib
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import types

from cached_signer import PIN, measured
from compact_frontier import digest128_profile

CHAIN_BITS = (4, 6, 7)
DEPTH = 4
SOURCE_LINE = "WOTS_C_CHAIN_BITS  = 4\n"
SERIAL = itertools.count()


def rewrite_source(source, chain_bits):
    if type(chain_bits) is not int or chain_bits not in CHAIN_BITS:
        raise ValueError("chain width outside this bounded experiment")
    if source.count(SOURCE_LINE) != 1:
        raise ValueError("expected exactly one pinned parameter declaration")
    changed = source.replace(SOURCE_LINE, f"WOTS_C_CHAIN_BITS  = {chain_bits}\n", 1)
    diff = "".join(difflib.unified_diff(source.splitlines(keepends=True),
                                       changed.splitlines(keepends=True),
                                       fromfile="pinned/impl/shrincs.py",
                                       tofile=f"experimental/b{chain_bits}/impl/shrincs.py", n=0))
    return changed, {"parameter": "WOTS_C_CHAIN_BITS", "before": 4, "after": chain_bits,
                     "declaration_matches": 1, "upstream_source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                     "loaded_source_sha256": hashlib.sha256(changed.encode()).hexdigest(),
                     "unified_diff": diff}


@dataclass(frozen=True)
class ExperimentalProfile:
    parameter_id: str
    chain_bits: int
    module: object
    source: dict

    @property
    def context(self):
        return b"UTXO-HBS-03/parameter-probe/" + self.parameter_id.encode()

    def fixture_seed(self, label="benchmark"):
        if type(label) is not str or not label:
            raise ValueError("public fixture label required")
        return hashlib.shake_256(b"PUBLIC HBS03 INDEPENDENT PARAMETER SEED\0"
                                + bytes.fromhex(PIN) + self.parameter_id.encode() + b"\0"
                                + label.encode()).digest(48)


def load_profile(upstream, chain_bits):
    root = Path(upstream).resolve()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise ValueError("upstream must remain clean at the pinned commit")
    source_path = root / "impl/shrincs.py"
    original = source_path.read_text()
    modified, patch = rewrite_source(original, chain_bits)
    module_name = f"hbs03_experimental_shrincs_b{chain_bits}_{next(SERIAL)}"
    module = types.ModuleType(module_name)
    module.__file__ = str(source_path)
    sys.modules[module_name] = module
    try:
        exec(compile(modified, f"<HBS03 experimental SHRINCS b{chain_bits}>", "exec"), module.__dict__)
    except BaseException:
        del sys.modules[module_name]
        raise
    expected = digest128_profile(chain_bits)
    if (module.WOTS_C_CHAIN_COUNT != expected["chains"]
            or module.WOTS_C_CONSTANT_SUM != expected["target_sum"]
            or module.WOTS_TW_CHAIN_BITS != 4 or module.SHRINCS_SL_SIGNATURE_SIZE != 5777):
        raise AssertionError("derived parameters disagree with the exact frontier")
    parameter_id = f"hbs03-experimental-shrincs-b{chain_bits}-d{DEPTH}-v1"
    return ExperimentalProfile(parameter_id, chain_bits, module, patch)


def make_fixture_key(profile, label="benchmark"):
    s = profile.module
    result = s.shrincs_keygen(profile.fixture_seed(label), bytes([s.FXMSS_SHAPE_BALANCED, DEPTH]))
    if isinstance(result, s.Err):
        raise RuntimeError("experimental fixture key generation failed")
    return result


def first_chain_secret(profile, seed):
    s = profile.module
    return s.PRF(seed[32:48], seed[:16],
                 s.WotsCPrf(s.FXMSS_HEIGHT - DEPTH, 0, s.FXMSS_SHAPE_BALANCED, DEPTH, 0))


def shared_seed_control(profiles):
    """Expose the unsafe parameter-domain overlap without producing a signature."""
    seed = hashlib.shake_256(b"PUBLIC HBS03 SHARED SEED NEGATIVE CONTROL").digest(48)
    secrets = [first_chain_secret(profile, seed) for profile in profiles]
    roots = []
    for profile in profiles:
        s = profile.module
        roots.append(s.fxmss_node(seed[:16], 0, s.FXMSS_HEIGHT, seed[32:48],
                                  s.FXMSS_SHAPE_BALANCED, DEPTH))
    if len(set(secrets)) != 1 or len(set(roots)) != len(profiles):
        raise AssertionError("shared-seed domain control did not reproduce")
    return {"same_seed_first_chain_secret_equal_across_profiles": True,
            "stateful_roots_differ": True,
            "first_chain_secret_sha256": hashlib.sha256(secrets[0]).hexdigest(),
            "stateful_root_hex": [root.hex() for root in roots],
            "signatures_produced": 0,
            "scope": "WotsCPrf commits tree layout but omits chain width. Separate fixture KDF domains prevent this overlap in active profiles."}


def fixture_message(counter, label="benchmark"):
    return hashlib.sha256(b"PUBLIC HBS03 PARAMETER MESSAGE\0" + label.encode()
                          + counter.to_bytes(4, "big")).digest()


def run_receipt(upstream):
    profiles = [load_profile(upstream, bits) for bits in CHAIN_BITS]
    independent = [first_chain_secret(profile, profile.fixture_seed()) for profile in profiles]
    assert len(set(independent)) == len(profiles)
    assert len({profile.fixture_seed() for profile in profiles}) == len(profiles)
    assert len({profile.context for profile in profiles}) == len(profiles)
    rows, public_keys, cross_profile_rejections = [], [], 0
    for profile in profiles:
        s = profile.module
        expected = digest128_profile(profile.chain_bits)
        (sk, pk), key_work = measured(s, make_fixture_key, profile)
        public_keys.append(pk)
        samples = []
        for counter in (0, (1 << DEPTH) - 1):
            message = fixture_message(counter)
            sig, sign_work = measured(s, s.shrincs_sign, message, profile.context, sk, counter, None)
            if isinstance(sig, s.Err):
                raise RuntimeError("experimental signing failed")
            verified, verify_work = measured(s, s.shrincs_verify, message, sig, profile.context, pk)
            changed_message = not s.shrincs_verify(message[:-1] + bytes([message[-1] ^ 1]), sig, profile.context, pk)
            changed_signature = not s.shrincs_verify(message, sig[:-1] + bytes([sig[-1] ^ 1]), profile.context, pk)
            foreign_contexts = 0
            foreign_verifiers = 0
            for other in profiles:
                if other.parameter_id == profile.parameter_id:
                    continue
                assert not s.shrincs_verify(message, sig, other.context, pk)
                assert not other.module.shrincs_verify(message, sig, profile.context, pk)
                foreign_contexts += 1
                foreign_verifiers += 1
            cross_profile_rejections += foreign_contexts + foreign_verifiers
            assert verified and changed_message and changed_signature
            assert len(sig) == expected["signature_bytes_if_hbs02_format_depth4"]
            nonce_offset = 17 + (DEPTH + 7) // 8
            samples.append({"counter": counter, "signature_bytes": len(sig),
                            "signature_sha256": hashlib.sha256(sig).hexdigest(),
                            "matched_experimental_verifier_accepts": verified,
                            "altered_message_rejected": changed_message,
                            "altered_signature_rejected": changed_signature,
                            "foreign_profile_contexts_rejected": foreign_contexts,
                            "foreign_profile_verifiers_rejected": foreign_verifiers,
                            "grind_attempts": int.from_bytes(sig[nonce_offset:nonce_offset + 2], "big") + 1,
                            "sign_work": sign_work, "verify_work": verify_work})
        rows.append({"parameter_id": profile.parameter_id, "chain_bits": profile.chain_bits,
                     "chains": s.WOTS_C_CHAIN_COUNT, "constant_sum": s.WOTS_C_CONSTANT_SUM,
                     "depth": DEPTH, "capacity": 1 << DEPTH, "context_hex": profile.context.hex(),
                     "fixture_seed_sha256": hashlib.sha256(profile.fixture_seed()).hexdigest(),
                     "first_chain_secret_sha256": hashlib.sha256(first_chain_secret(profile, profile.fixture_seed())).hexdigest(),
                     "public_key_hex": pk.hex(), "source_change": profile.source,
                     "keygen_work": key_work, "samples": samples})
    assert len(set(public_keys)) == len(profiles)
    return {"experiment": "UTXO-HBS-03 experimental chain-width probe", "status": "PASS",
            "upstream_commit": PIN, "crypto_samples": sum(len(row["samples"]) for row in rows),
            "cross_profile_rejections": cross_profile_rejections,
            "active_fixture_seeds_distinct": True, "active_first_chain_secrets_distinct": True,
            "active_public_keys_distinct": True, "profiles": rows,
            "shared_seed_negative_control": shared_seed_control(profiles),
            "scope": [
                "Changed-parameter experimental signer and matched verifier; no security approval or reduction is established.",
                "Only WOTS_C_CHAIN_BITS changes in isolated in-memory source; upstream checkout remains untouched.",
                "Profile ID enters the research context and seed KDF. The raw signature has no added profile tag; production needs authenticated parameter selection.",
                "Independent profile seeds prevent overlap caused by upstream WotsCPrf omitting chain width.",
                "Full reference SHA256 calls counted with per-call padding; key generation, signing and verification reported separately.",
                "Balanced depth4 samples use distinct counters0 and15; this probe implements no signing-state allocator.",
                "Stateless signing, adversarial forgery resistance, hardware behavior and native Bitcoin verification were untested.",
                "The unchanged upstream SHRINCS_SECURITY_BITS field supplies no security claim for the modified profiles.",
            ]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = run_receipt(args.upstream)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("PASS:", receipt["crypto_samples"], "experimental signatures; security evaluation remains open")
