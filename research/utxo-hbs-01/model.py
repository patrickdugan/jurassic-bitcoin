"""Educational SHA-256 Lamport model of a PROPOSED UTXO authorization rule.

This is neither Bitcoin Script nor SHRINCS. All fixture seeds are public.
Ledger reservation is an ideal atomic, irreversible operation; this module
implements no persistent database, TPM, HSM, or stateless recovery scheme.
"""
from dataclasses import asdict, dataclass, replace
import hashlib
import json


def H(data):
    return hashlib.sha256(data).digest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def bits(digest):
    return tuple((byte >> shift) & 1 for byte in digest for shift in range(7, -1, -1))


@dataclass(frozen=True)
class Output:
    recipient: str
    amount: int
    successor_root: str


@dataclass(frozen=True)
class Tx:
    network: str
    outpoint: str
    input_amount: int
    sequence: int
    outputs: tuple

    def body(self):
        return encode({"domain": "UTXO-HBS-01/transaction/v1", **asdict(self)})

    def digest(self, root, slot):
        return H(b"UTXO-HBS-01/authorization/v1\x00" + root
                 + slot.to_bytes(4, "big") + self.body())

    def txid(self):
        return H(self.body()).hex()


@dataclass(frozen=True)
class Witness:
    slot: int
    public_key: tuple
    signature: tuple
    path: tuple

    def wire(self):
        return (self.slot.to_bytes(4, "big") + bytes([len(self.path)])
                + b"".join(self.public_key + self.signature + self.path))


def leaf_hash(slot, public_key):
    return H(b"UTXO-HBS-01/leaf\x00" + slot.to_bytes(4, "big") + b"".join(public_key))


def parent_hash(left, right):
    return H(b"UTXO-HBS-01/node\x00" + left + right)


class FixtureTree:
    """Public fixture seeds and full 256-bit Lamport message digests.

    Derivation binds a pre-funding tree ID and capacity, preventing leaf
    transplantation across capacities. The final outpoint is bound later
    by Tx.digest, avoiding a circular dependence on the funding txid.
    """
    def __init__(self, seed=b"public-utxo-hbs-01-fixture", slots=16):
        if slots < 1 or slots & (slots - 1):
            raise ValueError("slots must be a positive power of two")
        self.slots = slots
        self.tree_id = H(b"UTXO-HBS-01/tree\x00" + slots.to_bytes(4, "big") + seed)
        self.public_keys = tuple(tuple(H(self.secret(j, i, b))
                                      for i in range(256) for b in (0, 1))
                                 for j in range(slots))
        self.levels = [tuple(leaf_hash(j, pk) for j, pk in enumerate(self.public_keys))]
        while len(self.levels[-1]) > 1:
            level = self.levels[-1]
            self.levels.append(tuple(parent_hash(level[i], level[i + 1])
                                     for i in range(0, len(level), 2)))
        self.root = self.levels[-1][0]

    def secret(self, slot, index, bit):
        return H(b"UTXO-HBS-01/secret\x00" + self.tree_id + slot.to_bytes(4, "big")
                 + index.to_bytes(2, "big") + bytes([bit]))

    def raw_sign(self, tx, slot):
        """Unprotected fixture primitive: callers must reserve the leaf first."""
        if not 0 <= slot < self.slots:
            raise ValueError("invalid slot")
        path = []
        position = slot
        for level in self.levels[:-1]:
            path.append(level[position ^ 1])
            position //= 2
        signature = tuple(self.secret(slot, i, b)
                          for i, b in enumerate(bits(tx.digest(self.root, slot))))
        return Witness(slot, self.public_keys[slot], signature, tuple(path))


def verify(tx, witness, root):
    if (witness.slot < 0 or witness.slot >= 2 ** len(witness.path)
            or len(root) != 32 or len(witness.public_key) != 512
            or len(witness.signature) != 256
            or any(len(x) != 32 for x in witness.public_key + witness.signature + witness.path)):
        return False
    node = leaf_hash(witness.slot, witness.public_key)
    position = witness.slot
    for sibling in witness.path:
        node = parent_hash(sibling, node) if position & 1 else parent_hash(node, sibling)
        position //= 2
    if node != root:
        return False
    return all(H(preimage) == witness.public_key[2 * i + bit]
               for i, (preimage, bit) in enumerate(zip(
                   witness.signature, bits(tx.digest(root, witness.slot)))))


class SigningError(RuntimeError):
    pass


class Ledger:
    """Ideal trusted service shared by all signers for a root. No rollback API."""
    def __init__(self):
        self.burned = set()
        self.cache = {}

    def reserve(self, root, capacity):
        for slot in range(capacity):
            if (root, slot) not in self.burned:
                self.burned.add((root, slot))
                return slot
        raise SigningError("stateful budget exhausted; separate recovery backend required")


class Signer:
    def __init__(self, tree, ledger, trusted_state=True):
        self.tree, self.ledger, self.trusted_state = tree, ledger, trusted_state

    def sign(self, tx, crash_after_reserve=False):
        if not self.trusted_state:
            raise SigningError("state uncertain; separate recovery backend required")
        request = (self.tree.root, tx.body())
        if request in self.ledger.cache:
            return self.ledger.cache[request]
        slot = self.ledger.reserve(self.tree.root, self.tree.slots)
        if crash_after_reserve:
            raise SigningError("simulated crash after irreversible reservation")
        witness = self.tree.raw_sign(tx, slot)
        self.ledger.cache[request] = witness
        return witness


@dataclass(frozen=True)
class Coin:
    network: str
    root: bytes
    amount: int


class Chain:
    """Synthetic one-spend UTXO rule; no Core, mempool, or Bitcoin serialization."""
    def __init__(self, coins):
        self.coins = dict(coins)

    def accept(self, tx, witness):
        coin = self.coins.get(tx.outpoint)
        if (coin is None or tx.network != coin.network or tx.input_amount != coin.amount
                or not tx.outputs or any(x.amount < 0 for x in tx.outputs)
                or sum(x.amount for x in tx.outputs) > coin.amount
                or not verify(tx, witness, coin.root)):
            return False
        try:
            roots = [bytes.fromhex(x.successor_root) for x in tx.outputs]
        except ValueError:
            return False
        if any(len(root) != 32 for root in roots):
            return False
        del self.coins[tx.outpoint]
        for index, (out, root) in enumerate(zip(tx.outputs, roots)):
            self.coins[f"{tx.txid()}:{index}"] = Coin(tx.network, root, out.amount)
        return True

    def reorg(self, tx, original_coin):
        """Undo this synthetic spend; signer state remains outside chainstate."""
        for index in range(len(tx.outputs)):
            self.coins.pop(f"{tx.txid()}:{index}", None)
        self.coins[tx.outpoint] = original_coin


def exposed_secrets(disclosures, root):
    """Extract only public signature material from one leaf's transcripts."""
    first = disclosures[0][1]
    exposed = {}
    for tx, witness in disclosures:
        if (witness.slot != first.slot or witness.public_key != first.public_key
                or witness.path != first.path or not verify(tx, witness, root)):
            raise ValueError("disclosures must authenticate under the same leaf")
        for i, bit in enumerate(bits(tx.digest(root, witness.slot))):
            exposed[i, bit] = witness.signature[i]
    return exposed


def forge(disclosures, target, root):
    """Recombine revealed preimages; no secret-key access or hash inversion."""
    first = disclosures[0][1]
    exposed = exposed_secrets(disclosures, root)
    try:
        signature = tuple(exposed[i, bit]
                          for i, bit in enumerate(bits(target.digest(root, first.slot))))
    except KeyError:
        return None
    return replace(first, signature=signature)


def example_tx(sequence=0, recipient="honest", successor_root=None, outpoint="funding:0"):
    successor_root = successor_root or H(b"public-successor-fixture").hex()
    return Tx("synthetic-regtest", outpoint, 100000, sequence,
              (Output(recipient, 99000 - sequence, successor_root),))
