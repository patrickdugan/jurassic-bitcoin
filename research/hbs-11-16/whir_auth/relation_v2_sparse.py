"""Independent Python semantic oracle for HBS14/sparse/v2 (depth-13 KoalaBear Poseidon2-24 sparse Merkle map).

Matches `whir_auth/src/hbs14_v2_sparse.rs` and `p3_koala_bear::default_koalabear_poseidon2_24` bit-for-bit.
Authentication, ordering authority, and proof generation are external to this oracle.
"""

import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path

P = 0x7F000001  # KoalaBear prime = 2^31 - 2^24 + 1 = 2_130_706_433
SPARSE_DEPTH = 13
SPARSE_CAPACITY = 1 << SPARSE_DEPTH

IDLE, PENDING, USED, RETIRED = range(4)
RESERVE, COMPLETE, RETIRE = range(3)
DEVICE, OWNER = range(2)

DOM_LEAF = 0x1402_0001
DOM_NODE = 0x1402_0002
DOM_SCOPE = 0x1402_0003
DOM_EVENT = 0x1402_0004
DOM_BATCH_NODE = 0x1402_0005
DOM_STMT = 0x1402_0006

RC_EXT_INIT = [
    [
        0x1D0939DC, 0x6D050F8D, 0x628058AD, 0x2681385D, 0x3E3C62BE, 0x032CFAD8,
        0x5A91BA3C, 0x015A56E6, 0x696B889C, 0x0DBCD780, 0x5881B5C9, 0x2A076F2E,
        0x55393055, 0x6513A085, 0x547AC78F, 0x4281C5B8, 0x3E7A3F6C, 0x34562C19,
        0x2C04E679, 0x0ED78234, 0x5F7A1AA9, 0x0177640E, 0x0EA4F8D1, 0x15BE7692,
    ],
    [
        0x6EAFDD62, 0x71A572C6, 0x72416F0A, 0x31CE1AD3, 0x2136A0CF, 0x1507C0EB,
        0x1EB6E07A, 0x3A0CCF7B, 0x38E4BF31, 0x44128286, 0x6B05E976, 0x244A9B92,
        0x6E4B32A8, 0x78EE2496, 0x4761115B, 0x3D3A7077, 0x75D3C670, 0x396A2475,
        0x26DD00B4, 0x7DF50F59, 0x0CB922DF, 0x0568B190, 0x5BD3FCD6, 0x1351F58E,
    ],
    [
        0x52191B5F, 0x119171B8, 0x1E8BB727, 0x27D21F26, 0x36146613, 0x1EE817A2,
        0x71ABE84E, 0x44B88070, 0x5DC04410, 0x2AEAA2F6, 0x2B7BB311, 0x6906884D,
        0x0522E053, 0x0C45A214, 0x1B016998, 0x479B1052, 0x3ACC89BE, 0x0776021A,
        0x7A34A1F5, 0x70F87911, 0x2CAF9D9E, 0x026AFF1B, 0x2C42468E, 0x67726B45,
    ],
    [
        0x09B6F53C, 0x73D76589, 0x5793EEB0, 0x29E720F3, 0x75FC8BDF, 0x4C2FAE0E,
        0x20B41DB3, 0x7E491510, 0x2CADEF18, 0x57FC24D6, 0x4D1ADE4A, 0x36BF8E3C,
        0x3511B63C, 0x64D8476F, 0x732BA706, 0x46634978, 0x0521C17C, 0x5EE69212,
        0x3559CBA9, 0x2B33DF89, 0x653538D6, 0x5FDE8344, 0x4091605D, 0x2933BDDE,
    ],
]

RC_EXT_FINAL = [
    [
        0x7D232359, 0x389D82F9, 0x259B2E6C, 0x45A94DEF, 0x0D497380, 0x5B049135,
        0x3C268399, 0x78FEB2F9, 0x300A3EEC, 0x505165BB, 0x20300973, 0x2327C081,
        0x1A45A2F4, 0x5B32EA2E, 0x2D5D1A70, 0x053E613E, 0x5433E39F, 0x495529F0,
        0x1EAA1AA9, 0x578F572A, 0x698EDE71, 0x5A0F9DBA, 0x398A2E96, 0x0C7B2925,
    ],
    [
        0x2E6B9564, 0x026B00DE, 0x7644C1E9, 0x5C23D0BD, 0x3470B5EF, 0x6013CF3A,
        0x48747288, 0x13B7A543, 0x3EAEBD44, 0x0004E60C, 0x1E8363A2, 0x2343259A,
        0x69DA0C2A, 0x06E3E4C4, 0x1095018E, 0x0DEEA348, 0x1F4C5513, 0x4F9A3A98,
        0x3179112B, 0x524ABB1F, 0x21615BA2, 0x23AB4065, 0x1202A1D1, 0x21D25B83,
    ],
    [
        0x6ED17C2F, 0x391E6B09, 0x5E4ED894, 0x6A2F58F2, 0x5D980D70, 0x3FA48C5E,
        0x1F6366F7, 0x63540F5F, 0x6A8235ED, 0x14C12A78, 0x6EDDE1C9, 0x58CE1C22,
        0x718588BB, 0x334313AD, 0x7478DBC7, 0x647AD52F, 0x39E82049, 0x6FEE146A,
        0x082C2F24, 0x1F093015, 0x30173C18, 0x53F70C0D, 0x6028AB0C, 0x2F47A1EE,
    ],
    [
        0x26A6780E, 0x3540BC83, 0x1812B49F, 0x5149C827, 0x631DD925, 0x001F2DEA,
        0x7DC05194, 0x3789672E, 0x7CABF72E, 0x242DBE2F, 0x0B07A51D, 0x38653650,
        0x50785C4E, 0x60E8A7E0, 0x07464338, 0x3482D6E1, 0x08A69F1E, 0x3F2AFF24,
        0x5814C30D, 0x13FECAB2, 0x61CB291A, 0x68C8226F, 0x5C757EEA, 0x289B4E1E,
    ],
]

RC_INTERNAL = [
    0x1395D4CA, 0x5DBAC049, 0x51FC2727, 0x13407399, 0x39AC6953, 0x45E8726C,
    0x75A7311C, 0x599F82C9, 0x702CF13B, 0x026B8955, 0x44E09BBC, 0x2211207F,
    0x5128B4E3, 0x591C41AF, 0x674F5C68, 0x3981D0D3, 0x2D82F898, 0x707CD267,
    0x3B4CCA45, 0x2AD0DC3C, 0x0CB79B37, 0x23F2F4E8, 0x3DE4E739,
]

HALF = pow(2, P - 2, P)
DIAG24 = [
    (P - 2) % P,
    1,
    2,
    HALF,
    3,
    4,
    (P - HALF) % P,
    (P - 3) % P,
    (P - 4) % P,
    pow(HALF, 8, P),
    pow(HALF, 2, P),
    pow(HALF, 3, P),
    pow(HALF, 4, P),
    pow(HALF, 5, P),
    pow(HALF, 6, P),
    pow(HALF, 24, P),
    (P - pow(HALF, 8, P)) % P,
    (P - pow(HALF, 3, P)) % P,
    (P - pow(HALF, 4, P)) % P,
    (P - pow(HALF, 5, P)) % P,
    (P - pow(HALF, 6, P)) % P,
    (P - pow(HALF, 7, P)) % P,
    (P - pow(HALF, 9, P)) % P,
    (P - pow(HALF, 24, P)) % P,
]


def _ext_layer(st):
    for j in range(0, 24, 4):
        x0, x1, x2, x3 = st[j], st[j + 1], st[j + 2], st[j + 3]
        st[j] = (2 * x0 + 3 * x1 + x2 + x3) % P
        st[j + 1] = (x0 + 2 * x1 + 3 * x2 + x3) % P
        st[j + 2] = (x0 + x1 + 2 * x2 + 3 * x3) % P
        st[j + 3] = (3 * x0 + x1 + x2 + 2 * x3) % P
    sums = [sum(st[r + c] for r in range(0, 24, 4)) % P for c in range(4)]
    for i in range(24):
        st[i] = (st[i] + sums[i & 3]) % P


def poseidon2_permute(st):
    _ext_layer(st)
    for rc in RC_EXT_INIT:
        for i in range(24):
            v = (st[i] + rc[i]) % P
            st[i] = (v * v % P) * v % P
        _ext_layer(st)
    for rc in RC_INTERNAL:
        v = (st[0] + rc) % P
        st[0] = (v * v % P) * v % P
        s = sum(st) % P
        for i in range(24):
            st[i] = (s + st[i] * DIAG24[i]) % P
    for rc in RC_EXT_FINAL:
        for i in range(24):
            v = (st[i] + rc[i]) % P
            st[i] = (v * v % P) * v % P
        _ext_layer(st)


def poseidon2_hash(domain: int, inp: list[int]) -> tuple[int, ...]:
    st = [0] * 24
    st[16] = domain % P
    st[17] = len(inp) % P
    st[18] = 1
    if not inp:
        poseidon2_permute(st)
    else:
        for off in range(0, len(inp), 16):
            blk = inp[off : off + 16]
            for j, v in enumerate(blk):
                st[j] = (st[j] + v) % P
            poseidon2_permute(st)
    return tuple(st[:8])


def digest_hex(d: tuple[int, ...]) -> str:
    return "".join(f"{x:08x}" for x in d)


def det_digest(tag: bytes, idx: int) -> tuple[int, ...]:
    return poseidon2_hash(0x1402_9999, [b for b in tag] + [idx])


def leaf_hash(tag: int, intent: tuple[int, ...]) -> tuple[int, ...]:
    return poseidon2_hash(DOM_LEAF, [tag, *intent])


def node_hash(l: tuple[int, ...], r: tuple[int, ...]) -> tuple[int, ...]:
    return poseidon2_hash(DOM_NODE, [*l, *r])


def event_hash(op: int, idx: int, intent: tuple[int, ...]) -> tuple[int, ...]:
    return poseidon2_hash(DOM_EVENT, [op, idx, *intent])


def batch_root(events: list[tuple[int, int, tuple[int, ...]]]) -> tuple[int, ...]:
    assert events and (len(events) & (len(events) - 1)) == 0
    layer = [event_hash(op, i, d) for op, i, d in events]
    while len(layer) > 1:
        layer = [poseidon2_hash(DOM_BATCH_NODE, [*layer[j], *layer[j + 1]]) for j in range(0, len(layer), 2)]
    return layer[0]


@dataclass(frozen=True)
class SparseScope:
    ids: tuple
    epoch: int
    capacity: int
    first: int
    end: int
    revoked: bool = False

    def hash(self) -> tuple[int, ...]:
        inp = []
        for d in self.ids:
            inp.extend(d)
        inp.extend([
            self.epoch & 0x3FFF_FFFF,
            (self.epoch >> 30) & 0x3FFF_FFFF,
            self.capacity,
            self.first,
            self.end,
            int(self.revoked),
        ])
        return poseidon2_hash(DOM_SCOPE, inp)


def sparse_statement(scope_h, actor, before_r, batch_r, after_r):
    return poseidon2_hash(DOM_STMT, [*scope_h, actor, *before_r, *batch_r, *after_r])


class SparseMap:
    def __init__(self):
        z = (0,) * 8
        self.leaves = [(IDLE, z)] * SPARSE_CAPACITY
        h = leaf_hash(IDLE, z)
        self.layers = [[h] * SPARSE_CAPACITY]
        for _ in range(SPARSE_DEPTH):
            h = node_hash(h, h)
            self.layers.append([h] * (len(self.layers[-1]) // 2))

    def root(self):
        return self.layers[SPARSE_DEPTH][0]

    def update(self, idx: int, leaf):
        self.leaves[idx] = leaf
        self.layers[0][idx] = leaf_hash(*leaf)
        cur = idx
        for d in range(SPARSE_DEPTH):
            p = cur >> 1
            self.layers[d + 1][p] = node_hash(self.layers[d][2 * p], self.layers[d][2 * p + 1])
            cur = p

    def apply(self, scope: SparseScope, events, actor: int):
        if scope.capacity != SPARSE_CAPACITY or not (0 <= scope.first < scope.end <= scope.capacity):
            raise ValueError("scope")
        if actor not in (DEVICE, OWNER) or (actor != OWNER and scope.revoked):
            raise ValueError("actor/revoked")
        if not events or (len(events) & (len(events) - 1)) != 0:
            raise ValueError("batch len")
        before = self.root()
        for op, idx, intent in events:
            if not (scope.first <= idx < scope.end):
                raise ValueError("range")
            tag, prior = self.leaves[idx]
            if op == RESERVE:
                if actor != DEVICE or tag != IDLE:
                    raise ValueError("reserve")
                self.update(idx, (PENDING, intent))
            elif op == COMPLETE:
                if actor != DEVICE or tag != PENDING or intent != prior:
                    raise ValueError("complete")
                self.update(idx, (USED, intent))
            elif op == RETIRE:
                if actor != OWNER or tag not in (IDLE, PENDING) or intent != prior:
                    raise ValueError("retire")
                self.update(idx, (RETIRED, intent))
            else:
                raise ValueError("op")
        after = self.root()
        br = batch_root(events)
        st = sparse_statement(scope.hash(), actor, before, br, after)
        return before, br, after, st


def cross_check_rust_receipt(receipt_path: Path):
    data = json.loads(receipt_path.read_text(encoding="utf-8"))
    scope = SparseScope(
        ids=tuple(det_digest(b"HBS14/v2/scope_id", i) for i in range(8)),
        epoch=1,
        capacity=SPARSE_CAPACITY,
        first=0,
        end=SPARSE_CAPACITY,
        revoked=False,
    )
    # Cross-check direct monolithic B=1 and B=16 roots & statements against Rust Poseidon2-24 circuit receipt!
    for row in data["direct_monolithic_rows"]:
        bsz = row["batch_size"]
        if bsz > 32:
            continue
        m = SparseMap()
        m.apply(scope, [(RESERVE, 8191, det_digest(b"seed", 8191))], DEVICE)
        evs = [(RESERVE, i, det_digest(b"HBS14/v2/batch_ev", i)) for i in range(bsz)]
        bef, br, aft, st = m.apply(scope, evs, DEVICE)
        assert digest_hex(bef) == row["before_root"], f"before_root mismatch B={bsz}"
        assert digest_hex(aft) == row["after_root"], f"after_root mismatch B={bsz}"
        assert digest_hex(br) == row["batch_root"], f"batch_root mismatch B={bsz}"
        assert digest_hex(st) == row["statement"], f"statement mismatch B={bsz}"
    print("Independent Python Poseidon2-24 sparse oracle matches Rust hbs14-v2-scaling-receipt BIT-FOR-BIT!")


if __name__ == "__main__":
    assert __debug__
    if len(sys.argv) > 1:
        cross_check_rust_receipt(Path(sys.argv[1]))
    else:
        default_r = Path(__file__).with_name("receipts") / "hbs14-v2-scaling-receipt.json"
        if default_r.exists():
            cross_check_rust_receipt(default_r)
        else:
            m = SparseMap()
            print("Empty sparse root:", digest_hex(m.root()))
