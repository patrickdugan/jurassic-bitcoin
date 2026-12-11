"""Restricted Bitcoin transaction digests and a fixture owner policy.

BIP143 SIGHASH_ALL is checked against its published vector. The service envelope
adds network and policy domains. This module implements no Bitcoin Script PQ
verifier and makes no claim that signing its envelope authorizes a Core spend.
"""
from dataclasses import dataclass
import hashlib

BIP143_PIN = "24e96e870fffaa257b465ce1f0370c14aac588e8"
MAX_MONEY = 21_000_000 * 100_000_000


def sha256(data):
    return hashlib.sha256(data).digest()


def dsha256(data):
    return sha256(sha256(data))


def uint(value, bits):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ValueError("noncanonical unsigned integer")
    return value.to_bytes(bits // 8, "little")


def money(value):
    if type(value) is not int or not 0 <= value <= MAX_MONEY:
        raise ValueError("amount outside fixture money range")
    return uint(value, 64)


def compact_size(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("invalid CompactSize")
    if value < 253:
        return bytes([value])
    for limit, marker, bits in ((2**16, 253, 16), (2**32, 254, 32), (2**64, 255, 64)):
        if value < limit:
            return bytes([marker]) + uint(value, bits)
    raise AssertionError("unreachable")


def script_bytes(script):
    if type(script) is not bytes or len(script) > 10_000:
        raise ValueError("invalid fixture script")
    return compact_size(len(script)) + script


def reject_codeseparator(script):
    """Require separator-free scripts; pushed 0xAB bytes remain data."""
    script_bytes(script)
    offset = 0
    while offset < len(script):
        opcode = script[offset]
        offset += 1
        if opcode == 0xAB:
            raise ValueError("OP_CODESEPARATOR outside this adapter's scope")
        size = opcode if opcode <= 75 else 0
        if opcode in (76, 77, 78):
            width = {76: 1, 77: 2, 78: 4}[opcode]
            if offset + width > len(script):
                raise ValueError("truncated push length")
            size = int.from_bytes(script[offset:offset + width], "little")
            offset += width
        offset += size
        if offset > len(script):
            raise ValueError("truncated pushed data")


@dataclass(frozen=True)
class TxInput:
    txid_le: bytes
    index: int
    sequence: int = 0xFFFFFFFD

    def outpoint(self):
        if type(self.txid_le) is not bytes or len(self.txid_le) != 32:
            raise ValueError("outpoint requires 32 wire-order bytes")
        return self.txid_le + uint(self.index, 32)


@dataclass(frozen=True)
class TxOutput:
    amount: int
    script: bytes

    def serialize(self):
        return money(self.amount) + script_bytes(self.script)


@dataclass(frozen=True)
class Transaction:
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    version: int = 2
    locktime: int = 0

    def validate(self):
        if type(self.inputs) is not tuple or type(self.outputs) is not tuple:
            raise ValueError("immutable tuple collections required")
        if not 1 <= len(self.inputs) <= 100 or not 1 <= len(self.outputs) <= 100:
            raise ValueError("transaction outside bounded adapter scope")
        if type(self.version) is not int or not 0 <= self.version < 2**31:
            raise ValueError("unsupported fixture transaction version")
        uint(self.locktime, 32)
        for item in self.inputs:
            if type(item) is not TxInput:
                raise ValueError("noncanonical input")
            item.outpoint()
            uint(item.sequence, 32)
        if len({item.outpoint() for item in self.inputs}) != len(self.inputs):
            raise ValueError("duplicate input")
        for item in self.outputs:
            if type(item) is not TxOutput:
                raise ValueError("noncanonical output")
            item.serialize()
        if sum(item.amount for item in self.outputs) > MAX_MONEY:
            raise ValueError("output sum outside money range")

    def serialize_unsigned(self):
        self.validate()
        return (uint(self.version, 32) + compact_size(len(self.inputs))
                + b"".join(i.outpoint() + b"\x00" + uint(i.sequence, 32) for i in self.inputs)
                + compact_size(len(self.outputs)) + b"".join(o.serialize() for o in self.outputs)
                + uint(self.locktime, 32))


def bip143_all(tx, input_index, script_code, amount, hash_type=1):
    tx.validate()
    if type(hash_type) is not int or hash_type != 1:
        raise ValueError("only exact SIGHASH_ALL is supported")
    if type(input_index) is not int or not 0 <= input_index < len(tx.inputs):
        raise ValueError("invalid input index")
    reject_codeseparator(script_code)
    current = tx.inputs[input_index]
    preimage = (uint(tx.version, 32)
                + dsha256(b"".join(i.outpoint() for i in tx.inputs))
                + dsha256(b"".join(uint(i.sequence, 32) for i in tx.inputs))
                + current.outpoint() + script_bytes(script_code) + money(amount)
                + uint(current.sequence, 32)
                + dsha256(b"".join(o.serialize() for o in tx.outputs))
                + uint(tx.locktime, 32) + uint(hash_type, 32))
    return dsha256(preimage)


@dataclass(frozen=True)
class OwnerPolicy:
    """Trusted fixture provisioning; expiry limits issuance at a supplied height.

    Issued signatures may remain usable after expiry. Policy authentication,
    trusted chain height and on-chain policy enforcement are external obligations.
    """
    network_id: bytes
    funding_outpoint: bytes
    funding_amount: int
    witness_script: bytes
    recipient_script: bytes
    change_script: bytes
    max_payment: int
    max_fee: int
    expiry_height: int

    def digest(self):
        if type(self.network_id) is not bytes or len(self.network_id) != 32:
            raise ValueError("network ID must be 32 bytes")
        if type(self.funding_outpoint) is not bytes or len(self.funding_outpoint) != 36:
            raise ValueError("funding outpoint must be 36 bytes")
        if self.recipient_script == self.change_script:
            raise ValueError("recipient and change must be distinguishable")
        return sha256(b"UTXO-HBS-03/owner-policy/v1\0" + self.network_id
                      + self.funding_outpoint + money(self.funding_amount)
                      + script_bytes(self.witness_script) + script_bytes(self.recipient_script)
                      + script_bytes(self.change_script) + money(self.max_payment)
                      + money(self.max_fee) + uint(self.expiry_height, 32))


def prepare_intent(tx, policy, current_height):
    """Check a one-input fixture spend under a provisioned funding/recipient policy."""
    tx.validate()
    policy_digest = policy.digest()
    uint(current_height, 32)
    if current_height > policy.expiry_height:
        raise ValueError("owner policy expired at supplied trusted height")
    if len(tx.inputs) != 1 or tx.inputs[0].outpoint() != policy.funding_outpoint:
        raise ValueError("funding input differs from provisioned UTXO")
    if len(tx.outputs) > 2 or len({o.script for o in tx.outputs}) != len(tx.outputs):
        raise ValueError("fixture permits one recipient and optional change")
    if any(o.script not in (policy.recipient_script, policy.change_script) for o in tx.outputs):
        raise ValueError("unapproved output script")
    payment = sum(o.amount for o in tx.outputs if o.script == policy.recipient_script)
    if not 0 < payment <= policy.max_payment:
        raise ValueError("payment outside delegated bound")
    fee = policy.funding_amount - sum(o.amount for o in tx.outputs)
    if not 0 <= fee <= policy.max_fee:
        raise ValueError("fee outside delegated bound")
    digest = bip143_all(tx, 0, policy.witness_script, policy.funding_amount)
    return {"schema": "utxo-hbs-03-bitcoin-intent-v1", "network_id": policy.network_id.hex(),
            "policy_digest": policy_digest.hex(), "sighash_type": 1,
            "bip143_digest": digest.hex(), "input_index": 0,
            "unsigned_tx_sha256": sha256(tx.serialize_unsigned()).hex()}


def fixture_transaction():
    source = TxInput(sha256(b"PUBLIC HBS03 funding transaction"), 0)
    # Public script bytes used to exercise digest binding; no PQ opcode is added.
    script = b"\x20" + sha256(b"PUBLIC HBS03 script fixture") + b"\x75\x51"
    pay_script = b"\x00\x20" + sha256(b"PUBLIC HBS03 recipient")
    change_script = b"\x00\x20" + sha256(b"PUBLIC HBS03 change")
    policy = OwnerPolicy(sha256(b"PUBLIC HBS03 synthetic network"), source.outpoint(),
                         100_000, script, pay_script, change_script, 20_000, 2_500, 1_000)
    tx = Transaction((source,), (TxOutput(10_000, pay_script), TxOutput(88_000, change_script)))
    return tx, policy


def published_vector():
    """BIP143 Native P2WPKH vector, using public transaction data only."""
    tx = Transaction((
        TxInput(bytes.fromhex("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f"), 0, 0xFFFFFFEE),
        TxInput(bytes.fromhex("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a"), 1, 0xFFFFFFFF)),
        (TxOutput(112_340_000, bytes.fromhex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")),
         TxOutput(223_450_000, bytes.fromhex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"))),
        version=1, locktime=17)
    code = bytes.fromhex("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac")
    expected = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    actual = bip143_all(tx, 1, code, 600_000_000).hex()
    if actual != expected:
        raise AssertionError("BIP143 vector mismatch")
    return {"source_pin": BIP143_PIN, "vector": "Native P2WPKH SIGHASH_ALL",
            "digest": actual, "matches": True}
