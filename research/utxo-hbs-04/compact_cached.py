#!/usr/bin/env python3
"""Compose experimental SHRINCS parameters with a public authentication cache.

Public deterministic fixtures only. A trusted provisioner pins the key/profile
binding before this interface is used. The caller must durably reserve each
leaf. This module supplies neither an allocator nor a parameter security proof.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys

HBS03 = Path(__file__).resolve().parents[1] / "utxo-hbs-03"
if str(HBS03) not in sys.path:
    sys.path.insert(0, str(HBS03))

from cached_signer import (PIN, CacheError, CachedSigner, PublicTreeCache,
                           build_cache, key_parts, measured)
from parameter_probe import load_profile as load_primitive

CHAIN_BITS = (4, 6, 7)
MAX_DEPTH = 6
CACHE_MAGIC = b"HBS04PROFILECACHE\0"
CONTEXT_DOMAIN = b"UTXO-HBS-04/profile-bound-stateful/v1\0"
KDF_DOMAIN = b"PUBLIC HBS04 PROFILE FIXTURE KDF v1\0"


class ProfileError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Profile:
    chain_bits: int
    depth: int
    module: object
    loaded_source_sha256: str

    def __post_init__(self):
        if (type(self.chain_bits) is not int or self.chain_bits not in CHAIN_BITS
                or type(self.depth) is not int or not 1 <= self.depth <= MAX_DEPTH
                or getattr(self.module, "WOTS_C_CHAIN_BITS", None) != self.chain_bits
                or type(self.loaded_source_sha256) is not str or len(self.loaded_source_sha256) != 64
                or any(c not in "0123456789abcdef" for c in self.loaded_source_sha256)):
            raise ProfileError("profile declaration disagrees with its bounded primitive")

    @property
    def manifest(self):
        return {"version": 1, "scheme": "experimental-shrincs-stateful",
                "reference_commit": PIN, "loaded_source_sha256": self.loaded_source_sha256,
                "chain_bits": self.chain_bits, "chain_count": self.module.WOTS_C_CHAIN_COUNT,
                "constant_sum": self.module.WOTS_C_CONSTANT_SUM, "node_bytes": 16,
                "tree_shape": "balanced", "tree_depth": self.depth,
                "wire": "pinned-shrincs-stateful", "fixture_kdf": "HBS04-profile-v1"}

    @property
    def commitment(self):
        return hashlib.sha256(b"HBS04 profile manifest\0" + canonical(self.manifest)).digest()

    @property
    def structure(self):
        return bytes([self.module.FXMSS_SHAPE_BALANCED, self.depth])

    @property
    def signature_bytes(self):
        return 1 + 16 + (self.depth + 7) // 8 + 2 + 16 * self.module.WOTS_C_CHAIN_COUNT + 16 * self.depth


def load_profile(upstream, chain_bits, depth):
    if type(chain_bits) is not int or chain_bits not in CHAIN_BITS:
        raise ProfileError("chain width outside this experiment")
    if type(depth) is not int or not 1 <= depth <= MAX_DEPTH:
        raise ProfileError("tree depth outside this experiment")
    primitive = load_primitive(upstream, chain_bits)
    return Profile(chain_bits, depth, primitive.module, primitive.source["loaded_source_sha256"])


def fixture_seed(profile, label="benchmark"):
    if type(label) is not str or not label:
        raise ProfileError("public fixture label required")
    label_bytes = label.encode("utf-8")
    return hashlib.shake_256(KDF_DOMAIN + profile.commitment
                            + len(label_bytes).to_bytes(4, "big") + label_bytes).digest(48)


def fixture_key(profile, label="benchmark"):
    pair = profile.module.shrincs_keygen(fixture_seed(profile, label), profile.structure)
    if isinstance(pair, profile.module.Err):
        raise RuntimeError("fixture key generation failed")
    return pair


@dataclass(frozen=True)
class KeyBinding:
    profile_commitment: bytes
    public_key: bytes

    @property
    def commitment(self):
        if (type(self.profile_commitment) is not bytes or len(self.profile_commitment) != 32
                or type(self.public_key) is not bytes or len(self.public_key) != 48):
            raise ProfileError("noncanonical key/profile binding")
        return hashlib.sha256(b"HBS04 key/profile binding\0" + self.profile_commitment + self.public_key).digest()

    def check(self, profile, trusted_commitment):
        if (type(trusted_commitment) is not bytes or len(trusted_commitment) != 32
                or self.profile_commitment != profile.commitment
                or self.commitment != trusted_commitment):
            raise ProfileError("profile or key differs from the provisioned binding")


@dataclass(frozen=True)
class ProfileCache:
    profile_commitment: bytes
    binding_commitment: bytes
    tree: PublicTreeCache

    def check(self, profile, binding):
        if (binding.profile_commitment != profile.commitment
                or type(self.profile_commitment) is not bytes
                or self.profile_commitment != profile.commitment
                or type(self.binding_commitment) is not bytes
                or self.binding_commitment != binding.commitment
                or type(self.tree) is not PublicTreeCache):
            raise CacheError("cache profile/key namespace differs from the pinned binding")
        self.tree.check_encoding(binding.public_key, profile.structure)

    def validate(self, profile, binding):
        self.check(profile, binding)
        self.tree.validate(profile.module, binding.public_key, profile.structure)

    def to_bytes(self):
        if (type(self.profile_commitment) is not bytes or len(self.profile_commitment) != 32
                or type(self.binding_commitment) is not bytes or len(self.binding_commitment) != 32):
            raise CacheError("cache profile header malformed")
        return CACHE_MAGIC + self.profile_commitment + self.binding_commitment + self.tree.to_bytes()

    @classmethod
    def from_bytes(cls, profile, binding, payload):
        if type(payload) is not bytes or not payload.startswith(CACHE_MAGIC):
            raise CacheError("profile cache magic invalid")
        offset = len(CACHE_MAGIC)
        if len(payload) < offset + 64:
            raise CacheError("profile cache header truncated")
        profile_id, binding_id = payload[offset:offset + 32], payload[offset + 32:offset + 64]
        if profile_id != profile.commitment or binding_id != binding.commitment:
            raise CacheError("serialized cache profile/key mismatch")
        tree = PublicTreeCache.from_bytes(profile.module, payload[offset + 64:],
                                         binding.public_key, profile.structure)
        result = cls(profile_id, binding_id, tree)
        result.check(profile, binding)
        return result


def build_profile_cache(profile, secret_key, binding):
    if binding.profile_commitment != profile.commitment:
        raise ProfileError("cache build profile differs from key binding")
    tree = build_cache(profile.module, secret_key, binding.public_key)
    result = ProfileCache(profile.commitment, binding.commitment, tree)
    result.check(profile, binding)
    return result


class ProfileVerifier:
    """A provisioned digest selects the profile; requests cannot replace it."""

    def __init__(self, profile, binding, *, trusted_binding_commitment):
        binding.check(profile, trusted_binding_commitment)
        self.profile = profile
        self.binding = binding
        self.trusted_binding_commitment = trusted_binding_commitment
        self.context = CONTEXT_DOMAIN + profile.commitment + trusted_binding_commitment
        assert len(self.context) <= 255

    def verify(self, message, signature, *, binding_commitment):
        if (type(binding_commitment) is not bytes or binding_commitment != self.trusted_binding_commitment
                or type(message) is not bytes or type(signature) is not bytes
                or len(signature) != self.profile.signature_bytes
                or signature[0] != self.profile.module.FXMSS_HEIGHT - self.profile.depth):
            return False
        return self.profile.module.shrincs_verify(message, signature, self.context, self.binding.public_key)


class ProfileCachedSigner(CachedSigner):
    """Cached signer with fixed profile, key and context after trusted provisioning."""

    def __init__(self, profile, secret_key, binding, cache, *, trusted_binding_commitment):
        self.verifier = ProfileVerifier(profile, binding, trusted_binding_commitment=trusted_binding_commitment)
        self.profile, self.binding = profile, binding
        self.s = profile.module
        key_parts(self.s, secret_key, binding.public_key)
        if secret_key[64:66] != profile.structure:
            raise ProfileError("secret key layout differs from profile")
        if type(cache) is not ProfileCache:
            raise CacheError("profile cache wrapper required")
        cache.validate(profile, binding)
        regenerated = self.s.shrincs_keygen(secret_key[:48], profile.structure)
        if isinstance(regenerated, self.s.Err) or regenerated != (secret_key, binding.public_key):
            raise CacheError("imported key roots disagree with seed")
        self.secret_key, self.public_key = secret_key, binding.public_key
        self.bound_cache, self.cache = cache, cache.tree
        self.context = self.verifier.context

    def sign(self, message, counter, *, binding_commitment, supplied_cache=None):
        if (type(binding_commitment) is not bytes
                or binding_commitment != self.verifier.trusted_binding_commitment):
            raise ProfileError("request differs from the provisioned binding")
        cache = self.bound_cache if supplied_cache is None else supplied_cache
        if type(cache) is not ProfileCache:
            raise CacheError("profile cache wrapper required")
        cache.check(self.profile, self.binding)
        return super().sign(message, self.context, counter, supplied_cache=cache.tree)


def first_chain_secret(profile, seed):
    s = profile.module
    return s.PRF(seed[32:48], seed[:16],
                 s.WotsCPrf(s.FXMSS_HEIGHT - profile.depth, 0,
                            s.FXMSS_SHAPE_BALANCED, profile.depth, 0))


def shared_seed_control(profiles):
    selected = [p for p in profiles if p.depth == 4]
    shared = hashlib.shake_256(b"PUBLIC HBS04 UNSAFE SHARED SEED CONTROL").digest(48)
    secrets = [first_chain_secret(p, shared) for p in selected]
    roots = [p.module.fxmss_node(shared[:16], 0, p.module.FXMSS_HEIGHT,
                                shared[32:48], p.module.FXMSS_SHAPE_BALANCED, p.depth)
             for p in selected]
    assert len(selected) == 3 and len(set(secrets)) == 1 and len(set(roots)) == 3
    return {"first_chain_secret_equal_across_widths": True,
            "stateful_roots_differ": True, "signatures_produced": 0,
            "shared_first_chain_secret_sha256": hashlib.sha256(secrets[0]).hexdigest(),
            "stateful_roots_sha256": [hashlib.sha256(root).hexdigest() for root in roots]}


def reject_cache_without_message_prf(signer, cache):
    s = signer.s
    original, calls = s.PRF_msg_sf, 0
    def forbidden(*args):
        nonlocal calls
        calls += 1
        raise AssertionError("foreign cache reached secret-dependent message PRF")
    s.PRF_msg_sf = forbidden
    rejected = False
    try:
        signer.sign(b"PUBLIC HBS04 rejection-only fixture", 0,
                    binding_commitment=signer.binding.commitment, supplied_cache=cache)
    except (CacheError, ProfileError):
        rejected = True
    finally:
        s.PRF_msg_sf = original
    assert rejected and calls == 0
    return calls


def run_receipt(upstream):
    profiles = [load_profile(upstream, bits, depth) for depth in (4, 6) for bits in CHAIN_BITS]
    fixtures = []
    for profile in profiles:
        s = profile.module
        (sk, pk), key_work = measured(s, fixture_key, profile)
        binding = KeyBinding(profile.commitment, pk)
        cache, precompute = measured(s, build_profile_cache, profile, sk, binding)
        imported, cache_load = measured(s, ProfileCache.from_bytes, profile, binding, cache.to_bytes())
        signer, cold_import = measured(s, ProfileCachedSigner, profile, sk, binding, imported,
                                       trusted_binding_commitment=binding.commitment)
        fixtures.append((profile, signer, {"manifest": profile.manifest,
            "profile_commitment": profile.commitment.hex(), "binding_commitment": binding.commitment.hex(),
            "capacity": 1 << profile.depth, "public_key_sha256": hashlib.sha256(pk).hexdigest(),
            "fixture_seed_sha256": hashlib.sha256(fixture_seed(profile)).hexdigest(),
            "first_chain_secret_sha256": hashlib.sha256(first_chain_secret(profile, fixture_seed(profile))).hexdigest(),
            "public_cache_node_bytes": 16 * sum(len(row) for row in cache.tree.levels),
            "inner_serialized_cache_bytes": len(cache.tree.to_bytes()),
            "profile_bound_cache_bytes": len(cache.to_bytes()),
            "profile_bound_cache_sha256": hashlib.sha256(cache.to_bytes()).hexdigest(),
            "keygen_work": key_work, "separate_cache_precompute_work": precompute,
            "cache_load_validation_work": cache_load, "cold_signer_import_work": cold_import}))

    rows, cross_gate, cross_width, cross_cache = [], 0, 0, 0
    for profile, signer, row in fixtures:
        s = profile.module
        samples = []
        for counter in (0, (1 << profile.depth) - 1):
            message = hashlib.sha256(b"PUBLIC HBS04 COMPACT CACHE MESSAGE\0" + counter.to_bytes(4, "big")).digest()
            reference, original_work = measured(s, s.shrincs_sign, message, signer.context, signer.secret_key, counter, None)
            signature, cached_work = measured(s, signer.sign, message, counter, binding_commitment=signer.binding.commitment)
            assert not isinstance(reference, s.Err) and signature == reference
            verified, verify_work = measured(s, signer.verifier.verify, message, signature,
                                             binding_commitment=signer.binding.commitment)
            changed_message = not signer.verifier.verify(message + b"x", signature, binding_commitment=signer.binding.commitment)
            changed_signature = not signer.verifier.verify(message, signature[:-1] + bytes([signature[-1] ^ 1]),
                                                            binding_commitment=signer.binding.commitment)
            assert verified and changed_message and changed_signature
            gates, widths = 0, 0
            for other_profile, other_signer, _ in fixtures:
                if other_signer is signer:
                    continue
                assert not other_signer.verifier.verify(message, signature, binding_commitment=signer.binding.commitment)
                gates += 1
                if other_profile.depth == profile.depth and other_profile.chain_bits != profile.chain_bits:
                    assert not other_profile.module.shrincs_verify(message, signature, signer.context, signer.public_key)
                    widths += 1
            cross_gate += gates
            cross_width += widths
            samples.append({"counter": counter, "signature_bytes": len(signature),
                "signature_sha256": hashlib.sha256(signature).hexdigest(),
                "byte_identical_to_reference": True, "matched_verifier_accepts": verified,
                "changed_message_rejected": changed_message, "changed_signature_rejected": changed_signature,
                "foreign_binding_gate_rejections": gates, "foreign_width_primitive_rejections": widths,
                "reference_sign_work": original_work, "cached_sign_work": cached_work, "verify_work": verify_work})
        cache_rejections = 0
        for _, other_signer, _ in fixtures:
            if other_signer is signer:
                continue
            reject_cache_without_message_prf(signer, other_signer.bound_cache)
            cache_rejections += 1
        cross_cache += cache_rejections
        row.update({"samples": samples, "foreign_cache_rejections_before_message_prf": cache_rejections,
                    "foreign_cache_message_prf_calls": 0})
        rows.append(row)

    assert len({row["fixture_seed_sha256"] for row in rows}) == len(rows)
    assert len({row["first_chain_secret_sha256"] for row in rows}) == len(rows)
    return {"experiment": "UTXO-HBS-04 compact profiles with public-tree caches", "status": "PASS",
        "upstream_commit": PIN, "crypto_samples": 12,
        "foreign_binding_gate_rejections": cross_gate,
        "foreign_width_primitive_rejections": cross_width,
        "foreign_cache_rejections_before_message_prf": cross_cache,
        "foreign_cache_message_prf_calls": 0,
        "active_fixture_seeds_distinct": True, "active_first_chain_secrets_distinct": True,
        "profiles": rows, "shared_seed_negative_control": shared_seed_control(profiles),
        "scope": [
            "Changed-parameter functional experiment. No security reduction or quantum qualification established.",
            "A trusted provisioner pins the binding digest; initial owner authentication and registry distribution remain external.",
            "The exact profile and key binding enter the signed context. Raw signature sizes exclude the provisioned public policy.",
            "Public cache headers bind profile and key before secret-dependent message work. Profile-specific fixture KDF prevents the demonstrated seed overlap.",
            "Reference and cache evaluate the same internal OTS message for each sampled leaf; counters0/last are distinct.",
            "SHA work counts cover calls inside the pinned primitive, including per-call padding. Fixture KDF and policy hashing use hashlib outside that counter.",
            "Key generation, separate precomputation, public cache loading and cold key import are reported separately from online signing.",
            "Caller must durably reserve leaves. This adapter supplies no state allocator, rollback protection or native Bitcoin verifier.",
            "Only balanced depths4/6 and widths4/6/7 execute. Stateless fallback and live reservation integration remain outside this arm.",
        ]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = run_receipt(args.upstream)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("PASS:", receipt["crypto_samples"], "compact/reference cached comparisons")
