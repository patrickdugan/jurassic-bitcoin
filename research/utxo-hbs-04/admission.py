"""Authenticated admission before an EspressoVM replica consumes a leaf.

Owner keys, key capacity and admission-state freshness are trusted provisioning
inputs. ML-DSA-44 uses the pinned EspressoVM implementation. Revocation controls
future replica admission; existing certificates and signatures remain valid.
"""
from copy import deepcopy
from dataclasses import dataclass
import hashlib
from itertools import combinations, product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "utxo-hbs-03"))
from espresso_bridge import canonical_hash_hex, leaf_reservation_id, reservation_payload
from wallet import canonical_intent

SCHEME = "ML-DSA-44"
PROFILE = "SHRINCS-v0.2.0-original-4bit"
MAX_FRAME = 64 * 1024
GRANT_FIELDS = {"schema", "scheme", "cluster_id", "config_epoch", "network", "key_id",
                "profile_id", "policy_digest", "device_pubkey", "signer_id",
                "first_counter", "last_counter", "not_before_height", "expires_height",
                "grant_nonce"}
REQUEST_FIELDS = {"op", "grant", "reservation_id", "policy_digest", "raw_payload_hex",
                  "device_signature"}
PAYLOAD_FIELDS = {"schema", "key_id", "counter", "intent_digest", "signer_id"}


class AdmissionRejected(ValueError):
    pass


def exact_fields(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise AdmissionRejected("noncanonical object fields")


def uint(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise AdmissionRejected("noncanonical unsigned integer")
    return value


def hex_bytes(value, size=None, limit=MAX_FRAME):
    if type(value) is not str or len(value) % 2 or len(value) > 2 * limit:
        raise AdmissionRejected("invalid hex string")
    try:
        data = bytes.fromhex(value)
    except ValueError as error:
        raise AdmissionRejected("invalid hex string") from error
    if data.hex() != value or (size is not None and len(data) != size):
        raise AdmissionRejected("noncanonical hex string")
    return data


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise AdmissionRejected("duplicate JSON key")
            result[key] = value
        return result
    try:
        return json.loads(data, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(AdmissionRejected("JSON constant")))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AdmissionRejected("invalid JSON") from error


def key_identity(full_public_key):
    return hashlib.sha256(b"UTXO-HBS-02/SHRINCS-v0.2.0/key\0" + full_public_key).hexdigest()


def device_identity(public_key_hex):
    return hashlib.sha256(b"UTXO-HBS-04/device/ML-DSA-44\0"
                          + hex_bytes(public_key_hex, 1312)).hexdigest()


def grant_digest(body):
    return hashlib.sha256(b"UTXO-HBS-04/grant-id\0" + canonical_intent(body)).hexdigest()


def grant_message(body):
    return b"UTXO-HBS-04/owner-grant\0" + canonical_intent(body)


def request_message(request):
    raw = hex_bytes(request["raw_payload_hex"], limit=4096)
    return b"UTXO-HBS-04/device-reserve\0" + canonical_intent({
        "schema": "utxo-hbs-04-device-request-v1",
        "grant_digest": grant_digest(request["grant"]["body"]),
        "reservation_id": request["reservation_id"],
        "policy_digest": request["policy_digest"],
        "payload_sha256": hashlib.sha256(raw).hexdigest()})


def sign_grant(crypto, owner_secret, body):
    return {"body": deepcopy(body),
            "owner_signature": crypto.scheme_sign_hex(SCHEME, owner_secret, grant_message(body))}


def sign_request(crypto, device_secret, grant, reservation_id, policy_digest, raw_payload):
    request = {"op": "reserve", "grant": deepcopy(grant), "reservation_id": reservation_id,
               "policy_digest": policy_digest, "raw_payload_hex": raw_payload.hex()}
    request["device_signature"] = crypto.scheme_sign_hex(SCHEME, device_secret, request_message(request))
    return request


def make_grant_body(config, key_id, device_public, policy_digest, nonce="01" * 32):
    return {"schema": "utxo-hbs-04-owner-grant-v1", "scheme": SCHEME,
            "cluster_id": config["cluster_id"], "config_epoch": config["config_epoch"],
            "network": config["network"], "key_id": key_id, "profile_id": PROFILE,
            "policy_digest": policy_digest, "device_pubkey": device_public,
            "signer_id": device_identity(device_public), "first_counter": 0,
            "last_counter": config["keys"][key_id]["capacity"] - 1,
            "not_before_height": 0, "expires_height": 100, "grant_nonce": nonce}


@dataclass(frozen=True)
class AdmittedRequest:
    reservation_id: str
    policy_digest: str
    raw_payload_hex: str
    grant_id: str


class AdmissionVerifier:
    """Immutable trusted snapshot; every request is checked before store access."""
    def __init__(self, config, crypto):
        config = deepcopy(config)
        exact_fields(config, {"schema", "cluster_id", "config_epoch", "network",
                              "trusted_height", "revoked_grants", "keys"})
        if config["schema"] != "utxo-hbs-04-admission-trust-v1":
            raise AdmissionRejected("unknown trust schema")
        for field in ("cluster_id", "network"):
            if type(config[field]) is not str or not 1 <= len(config[field]) <= 128:
                raise AdmissionRejected("invalid trust domain")
        uint(config["config_epoch"])
        uint(config["trusted_height"])
        if type(config["revoked_grants"]) is not list or type(config["keys"]) is not dict:
            raise AdmissionRejected("invalid trust collections")
        for digest in config["revoked_grants"]:
            hex_bytes(digest, 32)
        for key_id, registered in config["keys"].items():
            hex_bytes(key_id, 32)
            exact_fields(registered, {"full_public_key", "owner_pubkey", "profile_id", "capacity"})
            full_public_key = hex_bytes(registered["full_public_key"])
            if not full_public_key or key_identity(full_public_key) != key_id:
                raise AdmissionRejected("registered key identity mismatch")
            hex_bytes(registered["owner_pubkey"], 1312)
            if registered["profile_id"] != PROFILE or not 1 <= uint(registered["capacity"]) <= 2**16:
                raise AdmissionRejected("unsupported registered profile or capacity")
        self._config, self.crypto = config, crypto

    def verify(self, request):
        try:
            return self._verify(request)
        except (TypeError, KeyError, ValueError, OverflowError) as error:
            if isinstance(error, AdmissionRejected):
                raise
            raise AdmissionRejected("malformed admission request") from error

    def _verify(self, request):
        exact_fields(request, REQUEST_FIELDS)
        if request["op"] != "reserve":
            raise AdmissionRejected("unsupported operation")
        grant = request["grant"]
        exact_fields(grant, {"body", "owner_signature"})
        body = grant["body"]
        exact_fields(body, GRANT_FIELDS)
        if body["schema"] != "utxo-hbs-04-owner-grant-v1" or body["scheme"] != SCHEME:
            raise AdmissionRejected("unknown grant schema or scheme")
        for field in ("key_id", "policy_digest", "signer_id", "grant_nonce"):
            hex_bytes(body[field], 32)
        for field in ("reservation_id", "policy_digest"):
            hex_bytes(request[field], 32)
        for field in ("config_epoch", "first_counter", "last_counter", "not_before_height", "expires_height"):
            uint(body[field])
        hex_bytes(body["device_pubkey"], 1312)
        hex_bytes(grant["owner_signature"], 2420)
        hex_bytes(request["device_signature"], 2420)
        config = self._config
        for field in ("cluster_id", "config_epoch", "network"):
            if body[field] != config[field]:
                raise AdmissionRejected("grant trust domain mismatch")
        registered = config["keys"].get(body["key_id"])
        if registered is None or body["profile_id"] != registered["profile_id"]:
            raise AdmissionRejected("unregistered key or profile")
        if not 0 <= body["first_counter"] <= body["last_counter"] < registered["capacity"]:
            raise AdmissionRejected("grant exceeds key capacity")
        if not body["not_before_height"] <= config["trusted_height"] <= body["expires_height"]:
            raise AdmissionRejected("grant outside trusted height window")
        gid = grant_digest(body)
        if gid in config["revoked_grants"]:
            raise AdmissionRejected("grant revoked at trusted snapshot")
        if body["signer_id"] != device_identity(body["device_pubkey"]):
            raise AdmissionRejected("grant device identity mismatch")
        raw = hex_bytes(request["raw_payload_hex"], limit=4096)
        payload = strict_json(raw)
        exact_fields(payload, PAYLOAD_FIELDS)
        if canonical_intent(payload) != raw or payload["schema"] != "utxo-hbs-03-leaf-request-v1":
            raise AdmissionRejected("noncanonical leaf payload")
        for field in ("key_id", "intent_digest", "signer_id"):
            hex_bytes(payload[field], 32)
        counter = uint(payload["counter"])
        if payload["key_id"] != body["key_id"] or payload["signer_id"] != body["signer_id"]:
            raise AdmissionRejected("payload differs from delegated key/device")
        if not body["first_counter"] <= counter <= body["last_counter"]:
            raise AdmissionRejected("leaf outside delegated interval")
        if request["reservation_id"] != leaf_reservation_id(body["key_id"], counter):
            raise AdmissionRejected("reservation must identify actual key and leaf")
        if request["policy_digest"] != body["policy_digest"]:
            raise AdmissionRejected("policy differs from owner grant")
        if not self.crypto.scheme_verify_hex(SCHEME, registered["owner_pubkey"],
                                             grant_message(body), grant["owner_signature"]):
            raise AdmissionRejected("invalid owner signature")
        if not self.crypto.scheme_verify_hex(SCHEME, body["device_pubkey"],
                                             request_message(request), request["device_signature"]):
            raise AdmissionRejected("invalid device signature")
        return AdmittedRequest(request["reservation_id"], request["policy_digest"], raw.hex(), gid)


def admit_and_reserve(verifier, store, request):
    admitted = verifier.verify(request)
    return store.handle_reserve(reservation_id=admitted.reservation_id,
                                policy_digest=admitted.policy_digest,
                                raw_payload_hex=admitted.raw_payload_hex)


def revocation_quorum_enumeration():
    """Finite freshness bound, assuming retained updates and ideal identities.

    Honest updated replicas reject a revoked grant; stale honest replicas and
    Byzantine replicas may vote. This counts possible new vote collections.
    Existing votes can still be assembled into certificates after the update.
    """
    members = set(range(4))
    quorums = [set(q) for q in combinations(range(4), 3)]
    faults = [set(f) for size in (0, 1) for f in combinations(range(4), size)]
    rows = []
    for size in range(5):
        cases = possible = 0
        for updated, faulty, quorum in product(combinations(range(4), size), faults, quorums):
            updated = set(updated)
            cases += 1
            honest_updated = updated - faulty
            if not (quorum & honest_updated):
                possible += 1
        rows.append({"updated_replicas": size, "cases": cases,
                     "possible_revoked_grant_quorums": possible,
                     "guaranteed_blocks_new_quorums": possible == 0})
    assert [row["possible_revoked_grant_quorums"] for row in rows] == [20, 32, 12, 0, 0]
    return {"n": 4, "q": 3, "f": 1, "intersection_condition": "u + q - n > f",
            "minimum_updated_replicas_for_new_vote_quorums": 3, "rows": rows,
            "scope": "Retained honest updates and ideal identities; old votes/certificates remain valid."}


def fixture_authorities(crypto, full_public_key, capacity=16):
    """All seeds are public synthetic fixtures; no user keys are accessed."""
    owner_pk, owner_sk = crypto.derive_scheme_keypair(SCHEME, hashlib.sha256(b"PUBLIC HBS04 owner").digest())
    device_pk, device_sk = crypto.derive_scheme_keypair(SCHEME, hashlib.sha256(b"PUBLIC HBS04 device").digest())
    attacker_pk, attacker_sk = crypto.derive_scheme_keypair(SCHEME, hashlib.sha256(b"PUBLIC HBS04 outsider").digest())
    key_id = key_identity(full_public_key)
    config = {"schema": "utxo-hbs-04-admission-trust-v1", "cluster_id": "utxo-hbs-04-public-fixture",
              "config_epoch": 1, "network": "synthetic-regtest", "trusted_height": 10,
              "revoked_grants": [], "keys": {key_id: {"full_public_key": full_public_key.hex(),
              "owner_pubkey": owner_pk, "profile_id": PROFILE, "capacity": capacity}}}
    return config, owner_sk, device_pk, device_sk, attacker_pk, attacker_sk


def rejection_cases(crypto, config, owner_sk, device_pk, device_sk, attacker_sk, grant, raw):
    """Signed semantic errors plus unsigned/tampered outsider requests."""
    body = grant["body"]
    key_id = body["key_id"]
    def req(g=grant, payload=raw, rid=None, policy=None, secret=device_sk):
        parsed = strict_json(payload)
        actual_id = leaf_reservation_id(key_id, parsed["counter"]) if type(parsed["counter"]) is int else leaf_reservation_id(key_id, 0)
        return sign_request(crypto, secret, g, rid or actual_id,
                            policy or body["policy_digest"], payload)
    base = req()
    cases = {}
    bare = {k: v for k, v in base.items() if k not in ("grant", "device_signature")}
    cases["bare_upstream_rpc"] = bare
    cases["self_signed_outsider_grant"] = req(sign_grant(crypto, attacker_sk, body))
    cases["wrong_device_signature"] = req(secret=attacker_sk)
    for label, patch in {
        "wrong_network": {"network": "foreign-network"},
        "wrong_epoch": {"config_epoch": 2},
        "boolean_epoch": {"config_epoch": True},
        "wrong_profile": {"profile_id": "SHRINCS-v0.2.0-7bit"},
        "expired_grant": {"expires_height": 9},
        "future_grant": {"not_before_height": 11},
        "grant_exceeds_capacity": {"last_counter": config["keys"][key_id]["capacity"]},
        "wrong_device_identity": {"signer_id": "ff" * 32},
        "unknown_key": {"key_id": "ff" * 32},
    }.items():
        cases[label] = req(sign_grant(crypto, owner_sk, {**body, **patch}))
    cases["intent_scoped_reservation_id"] = req(rid=hashlib.sha256(b"UNSAFE alternate namespace").hexdigest())
    cases["policy_substitution"] = req(policy="ff" * 32)
    for label, patch in {
        "out_of_range_leaf": {"counter": body["last_counter"] + 1},
        "boolean_leaf": {"counter": True},
        "foreign_device_payload": {"signer_id": "ff" * 32},
        "noncanonical_key_hash": {"key_id": key_id.upper()},
        "unknown_payload_field": {"extra": 1},
    }.items():
        cases[label] = req(payload=canonical_intent({**strict_json(raw), **patch}))
    tampered = deepcopy(base)
    tampered["raw_payload_hex"] = canonical_intent({**strict_json(raw), "intent_digest": "ff" * 32}).hex()
    cases["payload_changed_after_device_signature"] = tampered
    duplicate = raw[:-1] + b',"counter":0}'
    cases["duplicate_payload_json_key"] = req(payload=raw)
    cases["duplicate_payload_json_key"]["raw_payload_hex"] = duplicate.hex()
    cases["untrusted_height_override"] = {**base, "trusted_height": 0}
    cases["malformed_signature_hex"] = {**base, "device_signature": "00"}
    for operation in ("set_byzantine", "sign_handover", "shutdown", "read"):
        cases["forbidden_" + operation] = {"op": operation}
    return cases
