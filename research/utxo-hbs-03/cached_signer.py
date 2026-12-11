#!/usr/bin/env python3
"""Cache public FXMSS nodes while preserving the pinned SHRINCS wire format.

Research fixtures only. The caller must reserve each counter durably before
signing. This adapter has no signing-state allocator. Its cache contains public
nodes and can be copied freely; a copy supplies no fresh signing authority.
"""
import argparse
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys

PIN = "4a01ad55578d83931ffa4b29f6a8931691725a12"
MAGIC = b"HBS03PUBTREE\0"
CTX = b"UTXO-HBS-03 cached paths v1"
MAX_DEPTH = 8


class CacheError(ValueError):
    pass


def load_reference(upstream):
    root = Path(upstream).resolve()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise ValueError("reference must be clean and match the pinned revision")
    sys.dont_write_bytecode = True
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    s = importlib.import_module("impl.shrincs")
    if Path(s.__file__).resolve() != root / "impl/shrincs.py":
        raise ValueError("unexpected reference module")
    return s


def measured(s, function, *args, **kwargs):
    original = s.sha256
    counts = {"sha256_calls": 0, "uncached_compression_blocks": 0}
    def counted(message):
        counts["sha256_calls"] += 1
        counts["uncached_compression_blocks"] += (len(message) + 72) // 64
        return original(message)
    s.sha256 = counted
    try:
        result = function(*args, **kwargs)
    finally:
        s.sha256 = original
    return result, counts


def fixture_key(s, label, depth):
    if type(depth) is not int or not 1 <= depth <= MAX_DEPTH:
        raise ValueError("fixture depth outside bounded balanced profiles")
    seed = hashlib.shake_256(b"PUBLIC HBS03 CACHE FIXTURE " + label.encode()
                            + bytes([depth])).digest(48)
    pair = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, depth]))
    if isinstance(pair, s.Err):
        raise RuntimeError("key generation failed")
    return pair


def key_parts(s, secret_key, public_key):
    if (type(secret_key) is not bytes or len(secret_key) != 82
            or type(public_key) is not bytes or len(public_key) != 48
            or s.shrincs_pubkey_from_seckey(secret_key) != public_key):
        raise CacheError("key encoding or public identity mismatch")
    structure = secret_key[64:66]
    if structure[0] != s.FXMSS_SHAPE_BALANCED or not 1 <= structure[1] <= MAX_DEPTH:
        raise CacheError("cache supports bounded balanced trees")
    return secret_key[:16], secret_key[16:32], public_key[:16], structure


@dataclass(frozen=True)
class PublicTreeCache:
    reference_commit: str
    public_key: bytes
    structure: bytes
    levels: tuple

    def check_encoding(self, public_key, structure):
        if (self.reference_commit != PIN or type(self.public_key) is not bytes
                or self.public_key != public_key or len(self.public_key) != 48
                or type(self.structure) is not bytes or self.structure != structure
                or len(structure) != 2 or structure[0] != 1
                or not 1 <= structure[1] <= MAX_DEPTH):
            raise CacheError("cache namespace mismatch")
        depth = structure[1]
        if type(self.levels) is not tuple or len(self.levels) != depth + 1:
            raise CacheError("noncanonical cache levels")
        for level, row in enumerate(self.levels):
            if (type(row) is not tuple or len(row) != 1 << (depth - level)
                    or any(type(value) is not bytes or len(value) != 16 for value in row)):
                raise CacheError("noncanonical cache node")

    def validate(self, s, public_key, structure):
        """Authenticate every node when a cache is loaded."""
        self.check_encoding(public_key, structure)
        height = s.FXMSS_HEIGHT - structure[1]
        for level in range(structure[1]):
            row, parents = self.levels[level:level + 2]
            for i in range(len(parents)):
                expected = s.H(public_key[:16], s.FxmssTree(height + level + 1, i),
                               row[2 * i] + row[2 * i + 1])
                if parents[i] != expected:
                    raise CacheError("cached parent disagrees with children")
        if self.levels[-1][0] != public_key[-16:]:
            raise CacheError("cache root disagrees with public key")

    def authenticated_path(self, s, public_key, structure, counter):
        """Check the selected public path before invoking secret-dependent code."""
        self.check_encoding(public_key, structure)
        depth = structure[1]
        if type(counter) is not int or not 0 <= counter < (1 << depth):
            raise CacheError("stateful counter outside provisioned capacity")
        height, position = s.FXMSS_HEIGHT - depth, counter
        node = self.levels[0][position]
        path = []
        for level in range(depth):
            sibling = self.levels[level][position ^ 1]
            path.append(sibling)
            payload = sibling + node if position & 1 else node + sibling
            position //= 2
            node = s.H(public_key[:16], s.FxmssTree(height + level + 1, position), payload)
        if node != public_key[-16:]:
            raise CacheError("selected path disagrees with public key")
        return b"".join(path)

    def to_bytes(self):
        self.check_encoding(self.public_key, self.structure)
        return (MAGIC + bytes.fromhex(self.reference_commit) + self.public_key + self.structure
                + b"".join(value for row in self.levels for value in row))

    @classmethod
    def from_bytes(cls, s, payload, public_key, structure):
        if type(payload) is not bytes or not payload.startswith(MAGIC):
            raise CacheError("cache header invalid")
        header_size = len(MAGIC) + 20 + 48 + 2
        if len(payload) < header_size:
            raise CacheError("truncated cache header")
        offset = len(MAGIC)
        reference = payload[offset:offset + 20].hex()
        offset += 20
        stored_key = payload[offset:offset + 48]
        offset += 48
        stored_structure = payload[offset:offset + 2]
        offset += 2
        if stored_structure != structure or len(structure) != 2 or not 1 <= structure[1] <= MAX_DEPTH:
            raise CacheError("cache layout mismatch")
        depth = structure[1]
        expected = header_size + 16 * ((1 << (depth + 1)) - 1)
        if len(payload) != expected:
            raise CacheError("cache length mismatch")
        levels = []
        for level in range(depth + 1):
            count = 1 << (depth - level)
            levels.append(tuple(payload[offset + i * 16:offset + (i + 1) * 16] for i in range(count)))
            offset += count * 16
        result = cls(reference, stored_key, stored_structure, tuple(levels))
        result.validate(s, public_key, structure)
        return result


def build_cache(s, secret_key, public_key):
    sk_seed, _, pk_seed, structure = key_parts(s, secret_key, public_key)
    shape, depth = structure
    height = s.FXMSS_HEIGHT - depth
    row = tuple(s.wots_c_pubkey_gen(sk_seed, pk_seed, height, index, shape, depth)
                for index in range(1 << depth))
    levels = [row]
    for level in range(depth):
        row = tuple(s.H(pk_seed, s.FxmssTree(height + level + 1, index),
                        row[2 * index] + row[2 * index + 1])
                    for index in range(len(row) // 2))
        levels.append(row)
    if row[0] != public_key[-16:]:
        raise CacheError("generated cache disagrees with stored stateful root")
    return PublicTreeCache(PIN, public_key, structure, tuple(levels))


@lru_cache(maxsize=16)
def validate_secret_key(upstream, secret_key, public_key):
    s = load_reference(upstream)
    key_parts(s, secret_key, public_key)
    pair = s.shrincs_keygen(secret_key[:48], secret_key[64:66])
    if isinstance(pair, s.Err) or pair != (secret_key, public_key):
        raise CacheError("imported key roots disagree with seed")


class CachedSigner:
    def __init__(self, upstream, secret_key, public_key, cache):
        self.s = load_reference(upstream)
        key_parts(self.s, secret_key, public_key)
        cache.validate(self.s, public_key, secret_key[64:66])
        validate_secret_key(str(Path(upstream).resolve()), secret_key, public_key)
        self.secret_key, self.public_key, self.cache = secret_key, public_key, cache

    def sign(self, message, ctx, counter, *, supplied_cache=None):
        """Stateful path only. Caller must already have consumed this counter."""
        if type(message) is not bytes or type(ctx) is not bytes or len(ctx) > 255:
            raise ValueError("message/context encoding invalid")
        s = self.s
        sk_seed, sk_prf, pk_seed, structure = key_parts(s, self.secret_key, self.public_key)
        cache = self.cache if supplied_cache is None else supplied_cache
        path = cache.authenticated_path(s, self.public_key, structure, counter)
        shape, depth = structure
        height = s.FXMSS_HEIGHT - depth
        sl_root, sf_root = self.public_key[16:32], self.public_key[32:48]
        bound = b"\x00" + bytes([len(ctx)]) + ctx + sl_root + message
        randomizer = s.PRF_msg_sf(sk_prf, pk_seed, height, counter, bound)
        digest = s.H_msg_sf(randomizer, pk_seed, sf_root, height, counter, bound)
        signature = s.wots_c_sign(digest, sk_seed, pk_seed, height, counter, shape, depth)
        if isinstance(signature, s.Err):
            raise RuntimeError("reference WOTS+C grinding exhausted")
        return bytes([height]) + randomizer + counter.to_bytes((depth + 7) // 8, "big") + signature + path


def run_receipt(upstream):
    s = load_reference(upstream)
    validate_secret_key.cache_clear()
    profiles = []
    for depth in (4, 6, 8):
        (sk, pk), keygen = measured(s, fixture_key, s, "benchmark-" + str(depth), depth)
        cache, precompute = measured(s, build_cache, s, sk, pk)
        imported, validation = measured(s, PublicTreeCache.from_bytes, s, cache.to_bytes(), pk, sk[64:66])
        signer, signer_import = measured(s, CachedSigner, upstream, sk, pk, imported)
        rows = []
        for counter in (0, 1, (1 << depth) - 1):
            message = hashlib.sha256(b"PUBLIC HBS03 message " + counter.to_bytes(4, "big")).digest()
            reference, original_work = measured(s, s.shrincs_sign, message, CTX, sk, counter, None)
            cached, cached_work = measured(s, signer.sign, message, CTX, counter)
            assert not isinstance(reference, s.Err) and cached == reference
            verified, verify_work = measured(s, s.shrincs_verify, message, cached, CTX, pk)
            changed_rejected = not s.shrincs_verify(message[:-1] + bytes([message[-1] ^ 1]), cached, CTX, pk)
            assert verified and changed_rejected
            rows.append({"counter": counter, "signature_bytes": len(cached),
                         "signature_sha256": hashlib.sha256(cached).hexdigest(),
                         "byte_identical_to_reference": True, "verified": verified,
                         "changed_message_rejected": changed_rejected,
                         "reference_sign_work": original_work, "cached_sign_work": cached_work,
                         "verify_work": verify_work})
        profiles.append({"capacity": 1 << depth, "depth": depth,
                         "public_key_sha256": hashlib.sha256(pk).hexdigest(),
                         "cache_node_count": sum(len(row) for row in cache.levels),
                         "cache_node_bytes": 16 * sum(len(row) for row in cache.levels),
                         "serialized_cache_bytes": len(cache.to_bytes()),
                         "cache_sha256": hashlib.sha256(cache.to_bytes()).hexdigest(),
                         "keygen_work": keygen, "separate_cache_precompute_work": precompute,
                         "cache_load_validation_work": validation,
                         "signer_import_validation_work": signer_import, "samples": rows})
    return {"experiment": "UTXO-HBS-03 cached authentication", "status": "PASS",
            "upstream_commit": PIN, "crypto_samples": sum(len(p["samples"]) for p in profiles),
            "profiles": profiles, "scope": {
                "wire": "Unchanged pinned SHRINCS parameters and encoding; no signature-byte reduction.",
                "cache": "Public nodes only; full key/layout/pin namespace, validated load and pre-sign selected-path check.",
                "work": "Uncached SHA256 compression blocks including per-call padding; cold key import and precompute reported separately.",
                "state": "Caller must durably reserve counters; this adapter implements no allocator or rollback protection.",
                "comparison": "Reference and cached code evaluate identical public test vectors at the same counter; no distinct internal OTS messages are compared under one leaf.",
                "limits": "Balanced depths4/6/8 sampled at counters0/1/last; no hardware cache, no secret chain cache, no optimized traversal benchmark."}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = run_receipt(args.upstream)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("PASS:", receipt["crypto_samples"], "cached/reference samples")
