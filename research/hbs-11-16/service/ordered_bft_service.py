"""HBS-13: Ordered PBFT-Style BFT Service, Committee Reconfiguration, and Protected 16/64-Leaf Leases.

Advances the HBS-05-10 live EspressoVM service with:
  1. Real multi-process OS replicas (4/3/1, 7/5/2, 10/7/3) running a 3-phase PBFT-style
     ordered log (PRE-PREPARE -> PREPARE -> COMMIT) with view-change carrying the highest
     PrepareCert across views, persistent SQLite WAL + out-of-band simulated NV monotonic
     counters, and real NIST FIPS 204 ML-DSA-44 signatures (via pinned EspressoVM@07cb0048).
  2. Ordered epoch reconfiguration (4/3/1 -> 7/5/2 -> 10/7/3) bound to authenticated
     state root, journal head, configuration digest, and monotonic epoch via dual-quorum
     HandoverCerts (old Q_old + new Q_new), fencing old signing authority.
  3. Adversarial controls:
     - Cross-epoch delayed votes & certificates
     - Competing proposals at the same sequence / overlapping leaf ranges
     - Byzantine equivocation + independently verifiable ML-DSA-44 EquivocationFraudProof
     - Interrupted handover (missing/partial new quorum) & clean retry
     - Partial revocation (< Q votes uncommitted; healed quorum revokes)
     - Stale replica snapshot restore detected by out-of-band simulated NV counter
  4. Irreversible 16-leaf and 64-leaf leases with restricted leaf-specific key material
     (no master seed at device) for 402 B (20-chain direct) and 338 B (16-chain direct)
     counter-free profiles, preserving consumed state across restarts, membership changes,
     abandoned leases, and replacement provisioning.
  5. Separate strict cancellation vs relaxed irreversible retirement receipts on pending
     and completed signing operations.
  6. Read-only TPM/HSM probe (zero hardware writes; hardware_qualification = False) +
     explicit hardware prerequisites record for non-clonable signing state.

Synthetic public fixtures ONLY. No production keys, no network exposure, no TPM writes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
from multiprocessing import get_context
from pathlib import Path

HERE = Path(__file__).resolve().parent
HBS11 = HERE.parent
REPO = HBS11.parents[1]
HBS05 = REPO / "research" / "hbs-05-10"
HBS04 = REPO / "research" / "utxo-hbs-04"
HBS03 = REPO / "research" / "utxo-hbs-03"

REF = Path(os.environ.get("HBS_REF", str(REPO.parent / "hbs-deps" / "shrincs"))).resolve()
EV = Path(os.environ.get("HBS_EV", str(REPO.parent / "EspressoVM"))).resolve()

sys.path[:0] = [str(HBS05), str(HBS05 / "joint"), str(HBS04), str(HBS03), str(EV / "src")]

import compact_cached as cc
from espressovm import pq_bft_disclosure as ev
from espressovm import pq_sigs as pq
from frontier import D, rank, unrank
from study import balanced, minimum

SCHEME = "ML-DSA-44"
CLUSTER = "hbs13/ordered-bft/synthetic"
PIN_EV = "07cb0048101ba7749f17a1217bd5df0972eab818"
PIN_SHRINCS = "4a01ad55578d83931ffa4b29f6a8931691725a12"


def H(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def H_obj(obj) -> str:
    return H(canonical(obj)).hex()


def require(ok: bool, msg: str = "rejected"):
    if not ok:
        raise ValueError(msg)


def verify_pin(path: Path, commit: str):
    rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(path), "status", "--porcelain"], text=True).strip()
    require(rev == commit and not dirty, f"pin mismatch for {path}: {rev} dirty={bool(dirty)}")


# ---------------------------------------------------------------------------
# Key Derivation & ML-DSA-44 Helpers (Deterministic Synthetic Keys Only)
# ---------------------------------------------------------------------------

_KEY_CACHE: dict[str, tuple[bytes, bytes]] = {}


def mldsa_key(label: str) -> tuple[bytes, bytes]:
    if label not in _KEY_CACHE:
        _KEY_CACHE[label] = pq.ml_dsa_44_keygen_from_seed(H(b"HBS13/mldsa44/" + label.encode()))
    return _KEY_CACHE[label]


def mldsa_sign(label: str, domain: bytes, obj) -> str:
    _, sk = mldsa_key(label)
    return pq.ml_dsa_44_sign(sk, domain + canonical(obj)).hex()


def mldsa_verify(pk_hex: str, domain: bytes, obj, sig_hex: str) -> bool:
    try:
        return bool(pq.ml_dsa_44_verify(bytes.fromhex(pk_hex), domain + canonical(obj), bytes.fromhex(sig_hex)))
    except Exception:
        return False


def quorum_params(n: int) -> tuple[int, int]:
    f = (n - 1) // 3
    q = 2 * f + 1
    assert 2 * q > n + f and q <= n - f
    return q, f


# ---------------------------------------------------------------------------
# Deterministic Authorization State Machine (Preserves Global Actual-Leaf ID)
# ---------------------------------------------------------------------------

class AuthStateMachine:
    """Authoritative leaf-state machine replicated by every PBFT node.

    Global leaf identity is strictly `(key_id, actual_leaf_index)` — independent
    of epoch, committee, grant, policy, or device. Once a leaf enters LEASED,
    PENDING, USED, BURNED, or RETIRED, it can NEVER be leased or used again.
    """

    def __init__(self):
        self.keys: dict[str, dict] = {}
        self.grants: dict[str, dict] = {}
        self.revoked_grants: set[str] = set()
        # Global actual-leaf maps keyed by f"{key_id}:{leaf_idx}"
        self.leased: dict[str, str] = {}      # leaf_key -> grant_id
        self.pending: dict[str, dict] = {}    # leaf_key -> {grant, intent, seq}
        self.used: dict[str, dict] = {}       # leaf_key -> {grant, intent, sig_hash}
        self.burned: dict[str, str] = {}      # leaf_key -> reason ("strict_cancel" | "relaxed_retire" | "abandoned_lease")
        self.epoch: int = 1
        self.committee_n: int = 4
        self.frozen: bool = False
        self.seq: int = 0
        self.journal_head: str = H(b"HBS13/genesis").hex()

    def state_root(self) -> str:
        snap = {
            "keys": sorted(self.keys.items()),
            "grants": sorted(self.grants.items()),
            "revoked": sorted(self.revoked_grants),
            "leased": sorted(self.leased.items()),
            "pending": sorted(self.pending.items()),
            "used": sorted(self.used.items()),
            "burned": sorted(self.burned.items()),
        }
        return H(b"HBS13/state-root/v1\0" + canonical(snap)).hex()

    def config_digest(self, epoch: int, n: int, pubkeys: dict[str, str]) -> str:
        q, f = quorum_params(n)
        return H_obj({"cluster": CLUSTER, "epoch": epoch, "n": n, "q": q, "f": f, "pubkeys": pubkeys})

    def apply_ordered_command(self, seq: int, cmd: dict) -> dict:
        require(seq == self.seq + 1, f"seq gap: got {seq}, want {self.seq + 1}")
        op = cmd.get("op")
        cmd_epoch = cmd.get("epoch")
        require(cmd_epoch == self.epoch, f"stale epoch: got {cmd_epoch}, current {self.epoch}")

        if op == "install_epoch":
            require(self.frozen, "cannot install_epoch unless frozen")
            new_epoch = cmd["new_epoch"]
            new_n = cmd["new_n"]
            require(new_epoch == self.epoch + 1 and new_n in (4, 7, 10), "bad handover target")
            cert = cmd["handover_cert"]
            # Verify dual-quorum handover certificate binds state_root, journal_head, config, epoch
            stmt = {
                "cluster": CLUSTER,
                "old_epoch": self.epoch,
                "old_n": self.committee_n,
                "new_epoch": new_epoch,
                "new_n": new_n,
                "state_root": self.state_root(),
                "journal_head": self.journal_head,
                "new_config_digest": cert["new_config_digest"],
            }
            require(cert["statement"] == stmt, "handover statement mismatch")
            old_q, _ = quorum_params(self.committee_n)
            new_q, _ = quorum_params(new_n)
            old_pks = cert["old_pubkeys"]
            new_pks = cert["new_pubkeys"]
            require(
                self.config_digest(new_epoch, new_n, new_pks) == cert["new_config_digest"],
                "new config digest mismatch",
            )
            require(len(cert["old_votes"]) >= old_q, "insufficient old quorum")
            require(len(cert["new_votes"]) >= new_q, "insufficient new quorum")
            for rid, sig in cert["old_votes"].items():
                require(rid in old_pks and mldsa_verify(old_pks[rid], b"HBS13/handover/old/", stmt, sig), "bad old handover vote")
            for rid, sig in cert["new_votes"].items():
                require(rid in new_pks and mldsa_verify(new_pks[rid], b"HBS13/handover/new/", stmt, sig), "bad new handover vote")
            self.epoch = new_epoch
            self.committee_n = new_n
            self.frozen = False
        elif op == "freeze_epoch":
            require(not self.frozen, "already frozen")
            self.frozen = True
        else:
            require(not self.frozen, "epoch is frozen pending handover")
            self._apply_auth_op(cmd)

        self.seq = seq
        self.journal_head = H(
            bytes.fromhex(self.journal_head)
            + seq.to_bytes(8, "big")
            + canonical(cmd)
            + bytes.fromhex(self.state_root())
        ).hex()
        return {
            "seq": self.seq,
            "epoch": self.epoch,
            "state_root": self.state_root(),
            "journal_head": self.journal_head,
            "frozen": self.frozen,
        }

    def _apply_auth_op(self, cmd: dict):
        op = cmd["op"]
        if op == "register_key":
            kid = cmd["key_id"]
            require(kid not in self.keys, "duplicate key")
            self.keys[kid] = {
                "owner_pk": cmd["owner_pk"],
                "capacity": int(cmd["capacity"]),
                "profile": cmd["profile"],
            }
        elif op == "lease_range":
            kid = cmd["key_id"]
            gid = cmd["grant_id"]
            lo, hi = int(cmd["start"]), int(cmd["end"])
            require(kid in self.keys, "unknown key")
            require(gid not in self.grants and gid not in self.revoked_grants, "duplicate grant")
            cap = self.keys[kid]["capacity"]
            require(0 <= lo < hi <= cap, "invalid lease range")
            # Verify owner signature over lease allocation
            require(
                mldsa_verify(self.keys[kid]["owner_pk"], b"HBS13/lease/", cmd["body"], cmd["owner_sig"]),
                "bad owner lease signature",
            )
            require(
                cmd["body"] == {
                    "key_id": kid,
                    "grant_id": gid,
                    "device_pk": cmd["device_pk"],
                    "start": lo,
                    "end": hi,
                    "epoch": self.epoch,
                },
                "lease body mismatch",
            )
            # Irreversible global leaf-identity check: NO leaf in [lo, hi) may EVER have been leased/used/burned
            for i in range(lo, hi):
                lk = f"{kid}:{i}"
                require(
                    lk not in self.leased and lk not in self.pending and lk not in self.used and lk not in self.burned,
                    f"leaf {lk} already allocated or consumed",
                )
            self.grants[gid] = {
                "key_id": kid,
                "device_pk": cmd["device_pk"],
                "start": lo,
                "end": hi,
                "lease_size": hi - lo,
            }
            for i in range(lo, hi):
                self.leased[f"{kid}:{i}"] = gid
        elif op == "reserve_leaf":
            gid = cmd["grant_id"]
            leaf = int(cmd["leaf"])
            intent = cmd["intent"]
            require(gid in self.grants and gid not in self.revoked_grants, "grant missing or revoked")
            g = self.grants[gid]
            kid = g["key_id"]
            require(g["start"] <= leaf < g["end"], "leaf outside grant")
            require(
                mldsa_verify(g["device_pk"], b"HBS13/reserve/", cmd["body"], cmd["device_sig"]),
                "bad device reserve signature",
            )
            require(cmd["body"] == {"grant_id": gid, "leaf": leaf, "intent": intent}, "reserve body mismatch")
            lk = f"{kid}:{leaf}"
            require(
                self.leased.get(lk) == gid and lk not in self.pending and lk not in self.used and lk not in self.burned,
                "leaf unavailable",
            )
            self.pending[lk] = {"grant_id": gid, "intent": intent}
        elif op == "complete_leaf":
            gid = cmd["grant_id"]
            leaf = int(cmd["leaf"])
            intent = cmd["intent"]
            sig_hash = cmd["sig_hash"]
            require(gid in self.grants and gid not in self.revoked_grants, "grant missing or revoked")
            g = self.grants[gid]
            kid = g["key_id"]
            lk = f"{kid}:{leaf}"
            require(lk in self.pending and lk not in self.used and lk not in self.burned, "not pending")
            require(self.pending[lk] == {"grant_id": gid, "intent": intent}, "intent mismatch")
            require(
                mldsa_verify(g["device_pk"], b"HBS13/complete/", cmd["body"], cmd["device_sig"]),
                "bad device complete signature",
            )
            require(
                cmd["body"] == {"grant_id": gid, "leaf": leaf, "intent": intent, "sig_hash": sig_hash},
                "complete body mismatch",
            )
            del self.pending[lk]
            self.used[lk] = {"grant_id": gid, "intent": intent, "sig_hash": sig_hash}
        elif op == "strict_cancel_leaf":
            # Strict cancellation: ONLY allowed if leaf is NOT pending (i.e., clean unused or already done/fenced)
            gid = cmd["grant_id"]
            leaf = int(cmd["leaf"])
            require(gid in self.grants, "unknown grant")
            g = self.grants[gid]
            kid = g["key_id"]
            require(
                mldsa_verify(self.keys[kid]["owner_pk"], b"HBS13/strict-cancel/", cmd["body"], cmd["owner_sig"]),
                "bad owner strict-cancel signature",
            )
            require(cmd["body"] == {"grant_id": gid, "leaf": leaf, "mode": "strict"}, "strict body mismatch")
            lk = f"{kid}:{leaf}"
            require(lk not in self.pending, "strict cancellation refused on pending uncertain leaf")
            self.burned[lk] = "strict_cancel"
        elif op == "relaxed_retire_leaf":
            # Relaxed irreversible retirement: consumes pending or idle leaf permanently; does not retract external egress
            gid = cmd["grant_id"]
            leaf = int(cmd["leaf"])
            require(gid in self.grants, "unknown grant")
            g = self.grants[gid]
            kid = g["key_id"]
            require(
                mldsa_verify(self.keys[kid]["owner_pk"], b"HBS13/relaxed-retire/", cmd["body"], cmd["owner_sig"]),
                "bad owner relaxed-retire signature",
            )
            require(cmd["body"] == {"grant_id": gid, "leaf": leaf, "mode": "relaxed"}, "relaxed body mismatch")
            lk = f"{kid}:{leaf}"
            self.pending.pop(lk, None)
            self.burned[lk] = "relaxed_retire"
        elif op == "revoke_grant":
            gid = cmd["grant_id"]
            require(gid in self.grants, "unknown grant")
            g = self.grants[gid]
            kid = g["key_id"]
            require(
                mldsa_verify(self.keys[kid]["owner_pk"], b"HBS13/revoke/", cmd["body"], cmd["owner_sig"]),
                "bad owner revoke signature",
            )
            require(cmd["body"] == {"grant_id": gid, "epoch": self.epoch}, "revoke body mismatch")
            self.revoked_grants.add(gid)
            # Irreversibly strand/retire every unused or pending leaf in the revoked lease range!
            for i in range(g["start"], g["end"]):
                lk = f"{kid}:{i}"
                if lk not in self.used and lk not in self.burned:
                    self.pending.pop(lk, None)
                    self.burned[lk] = "abandoned_lease"
        else:
            raise ValueError(f"unknown op: {op}")


# ---------------------------------------------------------------------------
# Multi-Process PBFT Replica Worker (SQLite WAL + Out-of-Band Simulated NV Counter)
# ---------------------------------------------------------------------------

def pbft_replica_worker(pipe, root_str: str, epoch: int, n: int, rid: int, init_log: list[tuple[int, dict]]):
    """Independent OS process running one PBFT replica with durable SQLite + simulated NV counter."""
    root = Path(root_str)
    db_path = root / f"pbft_e{epoch}_n{n}_r{rid}.sqlite3"
    nv_path = root / f"nv_e{epoch}_n{n}_r{rid}.json"
    nv = ev.SimulatedMonotonicCounterBackend(nv_path)
    label = f"pbft/e{epoch}/n{n}/r{rid}"
    pk_bytes, sk_bytes = mldsa_key(label)
    pk_hex = pk_bytes.hex()

    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS locks(epoch INT, view INT, seq INT, phase TEXT, digest TEXT, sig TEXT, PRIMARY KEY(epoch, view, seq, phase))"
    )
    conn.execute("CREATE TABLE IF NOT EXISTS committed(seq INT PRIMARY KEY, epoch INT, view INT, digest TEXT, cmd TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS view_changes(epoch INT, new_view INT, sig TEXT, PRIMARY KEY(epoch, new_view))")

    # Detect stale DB snapshot rollback against out-of-band simulated NV monotonic counter!
    row = conn.execute("SELECT v FROM meta WHERE k='nv_counter'").fetchone()
    db_nv = int(row[0]) if row else 0
    actual_nv, _ = nv.read()
    quarantined = False
    if db_nv < actual_nv:
        quarantined = True

    sm = AuthStateMachine()
    # Replay historical committed log transferred at epoch genesis
    for seq_i, cmd_i in init_log:
        sm.apply_ordered_command(seq_i, cmd_i)
    # Replay locally committed rows for this epoch
    for seq_i, cmd_json in conn.execute("SELECT seq, cmd FROM committed ORDER BY seq"):
        if seq_i > sm.seq:
            sm.apply_ordered_command(seq_i, json.loads(cmd_json))

    current_view = 0
    vc_row = conn.execute("SELECT max(new_view) FROM view_changes WHERE epoch=?", (epoch,)).fetchone()
    if vc_row and vc_row[0] is not None:
        current_view = int(vc_row[0])

    def bump_nv(head_hash: str) -> int:
        cur_nv, _ = nv.read()
        nxt, _ = nv.advance(cur_nv, head_hash)
        conn.execute("INSERT OR REPLACE INTO meta VALUES('nv_counter', ?)", (str(nxt),))
        return nxt

    pipe.send_bytes(canonical({"pk": pk_hex, "pid": os.getpid(), "quarantined": quarantined, "seq": sm.seq, "view": current_view}))

    while True:
        raw = pipe.recv_bytes(4 * 1024 * 1024)
        if not raw:
            break
        msg = json.loads(raw)
        action = msg["action"]

        if quarantined:
            pipe.send_bytes(canonical({"ok": False, "error": "quarantined_nv_rollback", "db_nv": db_nv, "actual_nv": actual_nv}))
            continue

        try:
            if action == "prepare":
                ev_epoch = int(msg["epoch"])
                view = int(msg["view"])
                seq = int(msg["seq"])
                cmd = msg["cmd"]
                dig = H_obj({"seq": seq, "cmd": cmd})
                require(ev_epoch == epoch and ev_epoch == sm.epoch, "epoch mismatch")
                require(view >= current_view, "stale view")
                # Validate command dry-run against current state machine before voting PREPARE!
                require(seq == sm.seq + 1, "unexpected seq")
                probe = AuthStateMachine()
                probe.__dict__ = {
                    k: (json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else set(v) if isinstance(v, set) else v)
                    for k, v in sm.__dict__.items()
                }
                probe.apply_ordered_command(seq, cmd)

                existing = conn.execute(
                    "SELECT digest, sig FROM locks WHERE epoch=? AND view=? AND seq=? AND phase='PREPARE'",
                    (epoch, view, seq),
                ).fetchone()
                if existing:
                    if existing[0] == dig:
                        pipe.send_bytes(canonical({"ok": True, "rid": rid, "digest": dig, "sig": existing[1], "cached": True}))
                    else:
                        pipe.send_bytes(canonical({"ok": False, "error": "conflicting_prepare_locked", "locked_digest": existing[0]}))
                    continue

                t0 = time.perf_counter()
                payload = {"cluster": CLUSTER, "phase": "PREPARE", "epoch": epoch, "view": view, "seq": seq, "digest": dig, "rid": rid}
                sig = pq.ml_dsa_44_sign(sk_bytes, b"HBS13/pbft/prepare/" + canonical(payload)).hex()
                sign_ms = (time.perf_counter() - t0) * 1000.0
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO locks VALUES(?,?,?,?,?,?)", (epoch, view, seq, "PREPARE", dig, sig))
                bump_nv(dig)
                conn.execute("COMMIT")
                pipe.send_bytes(canonical({"ok": True, "rid": rid, "digest": dig, "sig": sig, "sign_ms": round(sign_ms, 3)}))

            elif action == "commit":
                ev_epoch = int(msg["epoch"])
                view = int(msg["view"])
                seq = int(msg["seq"])
                cmd = msg["cmd"]
                dig = H_obj({"seq": seq, "cmd": cmd})
                prep_cert = msg["prepare_cert"]
                pubkeys = msg["pubkeys"]
                require(ev_epoch == epoch and ev_epoch == sm.epoch, "epoch mismatch")
                require(view >= current_view, "stale view")
                q, _ = quorum_params(n)
                require(len(prep_cert) >= q, "insufficient prepare cert")
                # Verify PrepareCert signatures
                for v_rid, v_sig in prep_cert.items():
                    p = {"cluster": CLUSTER, "phase": "PREPARE", "epoch": epoch, "view": view, "seq": seq, "digest": dig, "rid": int(v_rid)}
                    require(v_rid in pubkeys and mldsa_verify(pubkeys[v_rid], b"HBS13/pbft/prepare/", p, v_sig), "bad prepare cert vote")

                existing = conn.execute(
                    "SELECT digest, sig FROM locks WHERE epoch=? AND view=? AND seq=? AND phase='COMMIT'",
                    (epoch, view, seq),
                ).fetchone()
                if existing:
                    if existing[0] == dig:
                        pipe.send_bytes(canonical({"ok": True, "rid": rid, "digest": dig, "sig": existing[1], "state_root": sm.state_root(), "journal_head": sm.journal_head, "cached": True}))
                    else:
                        pipe.send_bytes(canonical({"ok": False, "error": "conflicting_commit_locked"}))
                    continue

                t0 = time.perf_counter()
                payload = {"cluster": CLUSTER, "phase": "COMMIT", "epoch": epoch, "view": view, "seq": seq, "digest": dig, "rid": rid}
                sig = pq.ml_dsa_44_sign(sk_bytes, b"HBS13/pbft/commit/" + canonical(payload)).hex()
                sign_ms = (time.perf_counter() - t0) * 1000.0

                res = sm.apply_ordered_command(seq, cmd)
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO locks VALUES(?,?,?,?,?,?)", (epoch, view, seq, "COMMIT", dig, sig))
                conn.execute("INSERT OR REPLACE INTO committed VALUES(?,?,?,?,?)", (seq, epoch, view, dig, json.dumps(cmd, sort_keys=True, separators=(",", ":"))))
                bump_nv(sm.journal_head)
                conn.execute("COMMIT")
                pipe.send_bytes(canonical({"ok": True, "rid": rid, "digest": dig, "sig": sig, "sign_ms": round(sign_ms, 3), **res}))

            elif action == "view_change":
                new_view = int(msg["new_view"])
                require(new_view > current_view, "view must increase")
                highest_prep = msg.get("highest_prepare")  # {view, seq, digest, prepare_cert} or None
                current_view = new_view
                payload = {"cluster": CLUSTER, "phase": "VIEW_CHANGE", "epoch": epoch, "new_view": new_view, "rid": rid, "highest_prepare_digest": H_obj(highest_prep) if highest_prep else None}
                sig = pq.ml_dsa_44_sign(sk_bytes, b"HBS13/pbft/vc/" + canonical(payload)).hex()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT OR REPLACE INTO view_changes VALUES(?,?,?)", (epoch, new_view, sig))
                bump_nv(H_obj(payload))
                conn.execute("COMMIT")
                pipe.send_bytes(canonical({"ok": True, "rid": rid, "new_view": new_view, "sig": sig, "payload": payload}))

            elif action == "sign_handover":
                role = msg["role"]  # "old" or "new"
                stmt = msg["statement"]
                if role == "old":
                    require(sm.frozen and stmt["state_root"] == sm.state_root() and stmt["journal_head"] == sm.journal_head, "old handover state mismatch")
                domain = b"HBS13/handover/old/" if role == "old" else b"HBS13/handover/new/"
                sig = pq.ml_dsa_44_sign(sk_bytes, domain + canonical(stmt)).hex()
                pipe.send_bytes(canonical({"ok": True, "rid": rid, "sig": sig}))

            elif action == "status":
                pipe.send_bytes(canonical({
                    "ok": True,
                    "rid": rid,
                    "epoch": sm.epoch,
                    "seq": sm.seq,
                    "view": current_view,
                    "frozen": sm.frozen,
                    "state_root": sm.state_root(),
                    "journal_head": sm.journal_head,
                    "nv": nv.read(),
                }))
            else:
                pipe.send_bytes(canonical({"ok": False, "error": f"unknown action {action}"}))
        except Exception as exc:
            pipe.send_bytes(canonical({"ok": False, "error": str(exc)}))

    conn.close()


class PbftCluster:
    """Supervisor for an N-process PBFT committee (N in {4, 7, 10}) at a fixed epoch."""

    def __init__(self, root: Path, epoch: int, n: int, init_log: list[tuple[int, dict]]):
        self.root = root
        self.epoch = epoch
        self.n = n
        self.q, self.f = quorum_params(n)
        self.init_log = list(init_log)
        self.view = 0
        self.ps = []
        self.channels = []
        self.pubkeys: dict[str, str] = {}
        self.pids: list[int] = []
        self.quarantined: dict[int, bool] = {}
        self.start()

    def start(self):
        self.ps = []
        self.channels = []
        self.pubkeys = {}
        self.pids = []
        self.quarantined = {}
        ctx = get_context("spawn")
        for rid in range(self.n):
            a, b = ctx.Pipe()
            p = ctx.Process(
                target=pbft_replica_worker,
                args=(b, str(self.root), self.epoch, self.n, rid, self.init_log),
                daemon=True,
            )
            p.start()
            b.close()
            self.ps.append(p)
            self.channels.append(a)
        for rid, a in enumerate(self.channels):
            info = json.loads(a.recv_bytes(1024 * 1024))
            self.pubkeys[str(rid)] = info["pk"]
            self.pids.append(info["pid"])
            self.quarantined[rid] = bool(info["quarantined"])

    def stop(self):
        for a in self.channels:
            a.send_bytes(b"")
        for p in self.ps:
            p.join(30)
            assert p.exitcode == 0
        for a in self.channels:
            a.close()

    def rpc(self, rid: int, payload: dict) -> dict:
        self.channels[rid].send_bytes(canonical(payload))
        return json.loads(self.channels[rid].recv_bytes(4 * 1024 * 1024))

    def broadcast(self, payload: dict, ids: list[int] | None = None) -> dict[int, dict]:
        targets = list(range(self.n)) if ids is None else ids
        for rid in targets:
            self.channels[rid].send_bytes(canonical(payload))
        return {rid: json.loads(self.channels[rid].recv_bytes(4 * 1024 * 1024)) for rid in targets}

    def propose_and_commit(self, seq: int, cmd: dict, ids: list[int] | None = None) -> dict:
        t0 = time.perf_counter()
        prep_res = self.broadcast({"action": "prepare", "epoch": self.epoch, "view": self.view, "seq": seq, "cmd": cmd}, ids=ids)
        prep_cert = {str(r): v["sig"] for r, v in prep_res.items() if v.get("ok")}
        if len(prep_cert) < self.q:
            raise ValueError(f"prepare quorum failed: {len(prep_cert)} < {self.q}: {prep_res}")

        com_res = self.broadcast(
            {
                "action": "commit",
                "epoch": self.epoch,
                "view": self.view,
                "seq": seq,
                "cmd": cmd,
                "prepare_cert": prep_cert,
                "pubkeys": self.pubkeys,
            },
            ids=ids,
        )
        com_cert = {str(r): v["sig"] for r, v in com_res.items() if v.get("ok")}
        if len(com_cert) < self.q:
            raise ValueError(f"commit quorum failed: {len(com_cert)} < {self.q}")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        sample_ok = next(v for v in com_res.values() if v.get("ok"))
        # Verify CommitCert independently using public keys only
        dig = H_obj({"seq": seq, "cmd": cmd})
        t_ver = time.perf_counter()
        for r_str, sig in com_cert.items():
            p = {"cluster": CLUSTER, "phase": "COMMIT", "epoch": self.epoch, "view": self.view, "seq": seq, "digest": dig, "rid": int(r_str)}
            require(mldsa_verify(self.pubkeys[r_str], b"HBS13/pbft/commit/", p, sig), "commit cert verification failed")
        ver_ms = (time.perf_counter() - t_ver) * 1000.0
        # Measure exact wire bytes (prepare + commit quorum signatures + framed command)
        cmd_bytes = len(canonical(cmd))
        cert_bytes = sum(len(bytes.fromhex(s)) for s in list(com_cert.values())[: self.q])
        return {
            "seq": seq,
            "epoch": sample_ok.get("epoch", self.epoch),
            "view": self.view,
            "digest": dig,
            "prepare_votes": len(prep_cert),
            "commit_votes": len(com_cert),
            "state_root": sample_ok["state_root"],
            "journal_head": sample_ok["journal_head"],
            "commit_wall_ms": round(elapsed_ms, 3),
            "cert_verify_ms": round(ver_ms, 3),
            "cmd_bytes": cmd_bytes,
            "quorum_commit_sig_bytes": cert_bytes,
            "prepare_cert": prep_cert,
            "commit_cert": com_cert,
        }


# ---------------------------------------------------------------------------
# Restricted Leaf-Specific Material Provisioning for Direct 402B & 338B Profiles
# ---------------------------------------------------------------------------

def build_direct_profile(n: int, v: int, depth: int):
    """Load pinned shrincs.py with direct-rank counter-free balanced caps (e.g. 402 B or 338 B)."""
    sign = minimum(n, v, D)
    assert sign is not None
    rad = balanced(n, sign + v)
    src = (REF / "impl/shrincs.py").read_text(encoding="utf8")
    a = src.index("WOTS_C_CHAIN_COUNT            = ceildiv(")
    z = src.index("\n)", src.index("WOTS_C_CONSTANT_SUM           = ceildiv(", a)) + 2
    src = (
        src[:a]
        + f"WOTS_C_CHAIN_COUNT = {n}\nWOTS_C_CHAINS_SIZE = {16 * n}\nWOTS_C_CONSTANT_SUM = {sign}\nRAD = {rad}"
        + src[z:]
    )
    old = ", 2**WOTS_C_CHAIN_BITS - 1, pk_seed"
    assert src.count(old) == 2
    src = src.replace(old, ", RAD[i]-1, pk_seed").replace(
        "assert start <= stop < 2**WOTS_C_CHAIN_BITS", "assert start <= stop < max(RAD)"
    )
    mod_name = f"hbs13_direct_{n}_{depth}"
    s = types.ModuleType(mod_name)
    sys.modules[mod_name] = s
    exec(compile(src, f"<{mod_name}>", "exec"), s.__dict__)

    def decode(seed, msg, h, i, c):
        if c != 0:
            return None
        label = int.from_bytes(s.H_grind(seed, s.WotsCGrind(h, i), msg, 0), "big")
        word = unrank(rad, v, label)
        assert rank(rad, v, word) == label
        return [r - 1 - x for r, x in zip(rad, word)]

    s.wots_c_map_digest = decode
    profile_id = H(b"HBS13/direct/v1" + H(src.encode()) + canonical([rad, v, depth]))
    seed = hashlib.shake_256(profile_id).digest(48)
    sk, pk = s.shrincs_keygen(seed, bytes([s.FXMSS_SHAPE_BALANCED, depth]))
    cache = cc.build_cache(s, sk, pk)
    cache.validate(s, pk, sk[64:66])
    ctx = profile_id + pk
    return s, rad, sign, v, sk, pk, cache, ctx, profile_id


def provision_restricted_lease(s, sk, pk, cache, depth: int, lo: int, hi: int) -> dict[int, tuple]:
    """Offline owner provisions ONLY leaf-specific starts + per-leaf PRF + auth path for [lo, hi).

    Device NEVER receives sk[0:16] (master SK.seed) or sk[16:32] (master SK.prf).
    """
    h = s.FXMSS_HEIGHT - depth
    structure = bytes([s.FXMSS_SHAPE_BALANCED, depth])
    material = {}
    for i in range(lo, hi):
        starts = [
            s.PRF(pk[:16], sk[:16], s.WotsCPrf(h, i, *structure, j))
            for j in range(s.WOTS_C_CHAIN_COUNT)
        ]
        leaf_prf = hmac.digest(sk[16:32], b"HBS13/restricted-leaf-prf/" + i.to_bytes(4, "big"), "sha256")[:16]
        path = cache.authenticated_path(s, pk, structure, i)
        material[i] = (starts, leaf_prf, path)
    return material


class RestrictedLeasedSigner:
    """Serialized non-clonable device boundary holding ONLY restricted leaf material [lo, hi).

    Maintains durable SQLite pending/done/fenced/retired log per actual leaf.
    """

    def __init__(self, db_path: Path, s, pk: bytes, ctx: bytes, depth: int, lo: int, hi: int, material: dict, expected_epoch: int):
        require(set(material) == set(range(lo, hi)), "material range mismatch")
        self.db_path = db_path
        self.s = s
        self.pk = pk
        self.ctx = ctx
        self.depth = depth
        self.lo = lo
        self.hi = hi
        self.material = material
        self.expected_epoch = expected_epoch
        self.primitive_calls = 0
        self.conn = sqlite3.connect(db_path, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("CREATE TABLE IF NOT EXISTS signer_meta(k TEXT PRIMARY KEY, v TEXT)")
        self.conn.execute("CREATE TABLE IF NOT EXISTS leaf_state(leaf INT PRIMARY KEY, intent TEXT, state TEXT, wire BLOB)")
        row = self.conn.execute("SELECT v FROM signer_meta WHERE k='epoch'").fetchone()
        if row is None:
            self.conn.execute("INSERT INTO signer_meta VALUES('epoch', ?)", (str(expected_epoch),))
        else:
            require(int(row[0]) <= expected_epoch, "signer epoch rollback")
            self.conn.execute("UPDATE signer_meta SET v=? WHERE k='epoch'", (str(expected_epoch),))

    def advance_epoch(self, new_epoch: int):
        require(new_epoch > self.expected_epoch, "epoch must advance monotonically")
        self.expected_epoch = new_epoch
        self.conn.execute("UPDATE signer_meta SET v=? WHERE k='epoch'", (str(new_epoch),))

    def sign_leaf(self, leaf: int, intent_hex: str, cert_epoch: int, interrupt: bool = False) -> bytes:
        require(cert_epoch == self.expected_epoch, "delayed/cross-epoch certificate rejected at signer fence")
        require(self.lo <= leaf < self.hi, "leaf outside restricted material")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute("SELECT intent, state, wire FROM leaf_state WHERE leaf=?", (leaf,)).fetchone()
            if row is not None:
                old_intent, old_state, old_wire = row
                if old_state == "done" and old_intent == intent_hex and old_wire is not None:
                    self.conn.execute("COMMIT")
                    return old_wire  # exact-byte idempotent retry without reinvoking primitive
                raise ValueError(f"leaf {leaf} blocked in state={old_state}")
            self.conn.execute("INSERT INTO leaf_state VALUES(?, ?, 'pending', NULL)", (leaf, intent_hex))
            self.conn.execute("COMMIT")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

        # Invoke primitive ONCE using ONLY restricted leaf starts + per-leaf PRF
        self.primitive_calls += 1
        starts, leaf_prf, path = self.material[leaf]
        h = self.s.FXMSS_HEIGHT - self.depth
        msg = bytes.fromhex(intent_hex)
        bound = bytes([0, len(self.ctx)]) + self.ctx + self.pk[16:32] + msg
        r = self.s.PRF_msg_sf(leaf_prf, self.pk[:16], h, leaf, bound)
        md = self.s.H_msg_sf(r, self.pk[:16], self.pk[32:], h, leaf, bound)
        c, digits = self.s.wots_c_grind_to_constant_sum(self.pk[:16], md, h, leaf)
        assert c == 0
        chains = b"".join(
            self.s.wots_c_chain_iter(x, 0, digits[j], self.pk[:16], h, leaf, j)
            for j, x in enumerate(starts)
        )
        # Counter-free direct wire format: height(1) + r(16) + leaf(1) + chains(16*n) + path(16*depth)
        wire = bytes([h]) + r + bytes([leaf]) + chains + path
        if interrupt:
            raise InterruptedError("simulated crash after pending lock before durable output")
        # Verify before persisting
        full_sig = wire[:18] + bytes(2) + wire[18:]
        assert self.s.shrincs_verify(msg, full_sig, self.ctx, self.pk)
        self.conn.execute("UPDATE leaf_state SET state='done', wire=? WHERE leaf=? AND state='pending'", (wire, leaf))
        return wire

    def apply_fence(self, leaf: int, mode: str) -> dict:
        """Apply strict cancellation or relaxed irreversible retirement at the signer boundary."""
        row = self.conn.execute("SELECT intent, state, wire FROM leaf_state WHERE leaf=?", (leaf,)).fetchone()
        if mode == "strict":
            if row is not None and row[1] == "pending":
                raise ValueError("strict_cancellation_blocked_by_pending_signing_operation")
            self.conn.execute(
                "INSERT OR REPLACE INTO leaf_state VALUES(?, ?, 'fenced_strict', NULL)",
                (leaf, row[0] if row else None),
            )
            return {
                "receipt_kind": "strict_cancellation",
                "leaf": leaf,
                "previous_state": row[1] if row else "idle",
                "new_state": "fenced_strict",
                "blocks_cached_replay": True,
                "retracts_previously_issued_signature": False,
            }
        elif mode == "relaxed":
            self.conn.execute(
                "INSERT OR REPLACE INTO leaf_state VALUES(?, ?, 'retired_irreversible', NULL)",
                (leaf, row[0] if row else None),
            )
            return {
                "receipt_kind": "relaxed_irreversible_retirement",
                "leaf": leaf,
                "previous_state": row[1] if row else "idle",
                "new_state": "retired_irreversible",
                "permanently_consumed": True,
                "promises_inflight_cancellation": False,
                "retracts_previously_issued_signature": False,
            }
        raise ValueError(f"unknown fence mode {mode}")

    def close(self):
        self.conn.close()


def verify_direct_wire(s, pk: bytes, ctx: bytes, msg: bytes, wire: bytes, expected_len: int) -> bool:
    if len(wire) != expected_len:
        return False
    return bool(s.shrincs_verify(msg, wire[:18] + bytes(2) + wire[18:], ctx, pk))


# ---------------------------------------------------------------------------
# Read-Only TPM / HSM Availability Probe & Hardware Prerequisites Record
# ---------------------------------------------------------------------------

def hardware_probe_readonly() -> dict:
    probe = ev.probe_physical_monotonic_storage()
    pnp_devices = []
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-PnpDevice -Class SecurityDevices -ErrorAction SilentlyContinue | Select-Object FriendlyName,Status | ConvertTo-Json",
                ],
                text=True,
                timeout=15,
            ).strip()
            if out:
                parsed = json.loads(out)
                pnp_devices = parsed if isinstance(parsed, list) else [parsed]
        except Exception:
            pass
    return {
        "probe_mode": "READ_ONLY_ZERO_DEVICE_WRITES",
        "espressovm_probe": probe,
        "windows_security_devices_readonly": pnp_devices,
        "hardware_qualification": False,
        "blocker": (
            "No authorized disposable TPM 2.0 NV monotonic-counter handle or FIPS 140-3 Level 3 HSM "
            "provisioned in unprivileged execution context. Physical TPM/HSM writes require explicit human "
            "authorization and dedicated disposable test handles. Software SQLite WAL + out-of-band "
            "SimulatedMonotonicCounterBackend used; non-clonable signer state remains an explicit assumption."
        ),
        "hardware_prerequisites_for_non_clonable_state": [
            "Hardware-enforced monotonic NV counter (TPM 2.0 NV_INDEX_COUNTER or HSM monotonic counter) bound to every replica vote and signer state transition before signature release.",
            "Non-exportable hardware-isolated leaf-key custody (per-leaf chain starts or HSM-sealed SK.seed) preventing VM snapshot cloning or seed extraction.",
            "Authenticated attestation binding active hardware counter handle, firmware PCRs, committee configuration digest, and epoch.",
            "Power-loss atomic counter-increment-before-sign protocol so interrupted signing cannot release a signature without advancing the hardware counter.",
        ],
    }


# ---------------------------------------------------------------------------
# End-to-End HBS-13 Qualification Execution
# ---------------------------------------------------------------------------

def run_campaign(out_path: Path):
    assert __debug__, "assertions required"
    verify_pin(EV, PIN_EV)
    verify_pin(REF, PIN_SHRINCS)

    print("=== HBS-13: Provisioning direct 402B (20-chain) and 338B (16-chain) keys ===")
    # Depth-7 (128 leaves) supports BOTH 16-leaf and 64-leaf leases on the same key with replacement ranges!
    s20, rad20, sign20, v20, sk20, pk20, cache20, ctx20, pid20 = build_direct_profile(20, 1200, depth=7)
    s16, rad16, sign16, v16, sk16, pk16, cache16, ctx16, pid16 = build_direct_profile(16, 3200, depth=7)
    # Expected wire sizes at depth=7 (128 leaves): 18 + 16*n + 16*7 = 130 + 16*n
    # (At depth=4 / 16 leaves: 402 B and 338 B; at depth=7 / 128 leaves: 450 B and 386 B)
    wire_len_20_d7 = 18 + 16 * (20 + 7)  # 450 B (402 B at depth 4)
    wire_len_16_d7 = 18 + 16 * (16 + 7)  # 386 B (338 B at depth 4)

    owner_pk, _ = mldsa_key("hbs13/owner")
    dev16_pk, _ = mldsa_key("hbs13/dev16")
    dev16_rep_pk, _ = mldsa_key("hbs13/dev16-replacement")
    dev64_pk, _ = mldsa_key("hbs13/dev64")
    dev64_rep_pk, _ = mldsa_key("hbs13/dev64-replacement")

    owner_pk_hex = owner_pk.hex()
    dev16_pk_hex = dev16_pk.hex()
    dev16_rep_pk_hex = dev16_rep_pk.hex()
    dev64_pk_hex = dev64_pk.hex()
    dev64_rep_pk_hex = dev64_rep_pk.hex()

    kid20 = H(b"key20:" + pk20).hex()
    kid16 = H(b"key16:" + pk16).hex()

    committed_log: list[tuple[int, dict]] = []
    commit_metrics: list[dict] = []
    controls: dict[str, object] = {}

    def next_seq() -> int:
        return len(committed_log) + 1

    def exec_cmd(cluster: PbftCluster, cmd: dict, label: str, ids=None) -> dict:
        seq = next_seq()
        res = cluster.propose_and_commit(seq, cmd, ids=ids)
        committed_log.append((seq, cmd))
        commit_metrics.append({
            "label": label,
            "op": cmd["op"],
            "epoch": cluster.epoch,
            "n": cluster.n,
            "q": cluster.q,
            "f": cluster.f,
            "seq": seq,
            "commit_wall_ms": res["commit_wall_ms"],
            "cert_verify_ms": res["cert_verify_ms"],
            "cmd_bytes": res["cmd_bytes"],
            "quorum_commit_sig_bytes": res["quorum_commit_sig_bytes"],
        })
        return res

    with tempfile.TemporaryDirectory(prefix="hbs13-pbft-") as tmp_str:
        tmp = Path(tmp_str)

        # =====================================================================
        # EPOCH 1: N = 4, Q = 3, f = 1
        # =====================================================================
        print("=== Epoch 1: N=4, Q=3, f=1 live PBFT cluster ===")
        c1 = PbftCluster(tmp, epoch=1, n=4, init_log=[])
        assert len(set(c1.pids)) == 4 and not any(c1.quarantined.values())

        # Register both 128-leaf direct keys
        exec_cmd(c1, {"op": "register_key", "epoch": 1, "key_id": kid20, "owner_pk": owner_pk_hex, "capacity": 128, "profile": "direct-20-chain-402B@16"}, "reg_key20")
        exec_cmd(c1, {"op": "register_key", "epoch": 1, "key_id": kid16, "owner_pk": owner_pk_hex, "capacity": 128, "profile": "direct-16-chain-338B@16"}, "reg_key16")

        # Allocate 16-leaf irreversible lease [0, 16) on 20-chain key & 64-leaf lease [0, 64) on 16-chain key
        lease16_body = {"key_id": kid20, "grant_id": "g16-a", "device_pk": dev16_pk_hex, "start": 0, "end": 16, "epoch": 1}
        exec_cmd(c1, {"op": "lease_range", "epoch": 1, **lease16_body, "body": lease16_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", lease16_body)}, "lease_16")

        lease64_body = {"key_id": kid16, "grant_id": "g64-a", "device_pk": dev64_pk_hex, "start": 0, "end": 64, "epoch": 1}
        exec_cmd(c1, {"op": "lease_range", "epoch": 1, **lease64_body, "body": lease64_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", lease64_body)}, "lease_64")

        # Competing overlapping lease proposal must be REJECTED by honest replicas!
        bad_overlap_body = {"key_id": kid20, "grant_id": "g16-overlap", "device_pk": dev16_rep_pk_hex, "start": 8, "end": 24, "epoch": 1}
        bad_overlap_cmd = {"op": "lease_range", "epoch": 1, **bad_overlap_body, "body": bad_overlap_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", bad_overlap_body)}
        try:
            c1.propose_and_commit(next_seq(), bad_overlap_cmd)
            raise AssertionError("overlapping lease should have failed")
        except ValueError:
            controls["overlapping_lease_rejected"] = True

        # Provision restricted devices (NO master seed!)
        mat16 = provision_restricted_lease(s20, sk20, pk20, cache20, 7, 0, 16)
        mat64 = provision_restricted_lease(s16, sk16, pk16, cache16, 7, 0, 64)
        dev16_db = tmp / "dev16.sqlite3"
        dev64_db = tmp / "dev64.sqlite3"
        signer16 = RestrictedLeasedSigner(dev16_db, s20, pk20, ctx20, 7, 0, 16, mat16, expected_epoch=1)
        signer64 = RestrictedLeasedSigner(dev64_db, s16, pk16, ctx16, 7, 0, 64, mat64, expected_epoch=1)

        # 1a. Reserve, sign, exact-byte retry, and complete leaf 0 on 16-leaf lease
        intent0 = H(b"hbs13/pay/16/leaf0").hex()
        r0_body = {"grant_id": "g16-a", "leaf": 0, "intent": intent0}
        res0 = exec_cmd(c1, {"op": "reserve_leaf", "epoch": 1, **r0_body, "body": r0_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", r0_body)}, "reserve_leaf0")
        sig0 = signer16.sign_leaf(0, intent0, cert_epoch=1)
        assert len(sig0) == wire_len_20_d7
        assert verify_direct_wire(s20, pk20, ctx20, bytes.fromhex(intent0), sig0, wire_len_20_d7)
        # Exact-byte retry reads cached bytes without incrementing primitive_calls!
        assert signer16.sign_leaf(0, intent0, cert_epoch=1) == sig0 and signer16.primitive_calls == 1
        c0_body = {"grant_id": "g16-a", "leaf": 0, "intent": intent0, "sig_hash": H(sig0).hex()}
        exec_cmd(c1, {"op": "complete_leaf", "epoch": 1, **c0_body, "body": c0_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/complete/", c0_body)}, "complete_leaf0")
        controls["leaf0_exact_retry_single_call"] = True

        # Strict cancellation on completed leaf 0: blocks cached replay, does NOT invalidate issued signature!
        sc0_body = {"grant_id": "g16-a", "leaf": 0, "mode": "strict"}
        exec_cmd(c1, {"op": "strict_cancel_leaf", "epoch": 1, **sc0_body, "body": sc0_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/strict-cancel/", sc0_body)}, "strict_cancel_leaf0")
        strict_receipt_leaf0 = signer16.apply_fence(0, "strict")
        try:
            signer16.sign_leaf(0, intent0, cert_epoch=1)
            raise AssertionError("cached replay must be blocked after strict fence")
        except ValueError:
            pass
        assert verify_direct_wire(s20, pk20, ctx20, bytes.fromhex(intent0), sig0, wire_len_20_d7)
        controls["strict_cancel_blocks_cached_replay_preserves_issued_sig"] = True

        # 1b. Pending signing operation interrupted after durable PENDING lock -> strict cancel REFUSED, relaxed retirement SUCCEEDS!
        intent1 = H(b"hbs13/pay/16/leaf1-pending").hex()
        r1_body = {"grant_id": "g16-a", "leaf": 1, "intent": intent1}
        exec_cmd(c1, {"op": "reserve_leaf", "epoch": 1, **r1_body, "body": r1_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", r1_body)}, "reserve_leaf1_pending")
        try:
            signer16.sign_leaf(1, intent1, cert_epoch=1, interrupt=True)
            raise AssertionError("interrupt expected")
        except InterruptedError:
            pass
        # Restart device signer after crash!
        signer16.close()
        signer16 = RestrictedLeasedSigner(dev16_db, s20, pk20, ctx20, 7, 0, 16, mat16, expected_epoch=1)
        # Re-attempting leaf 1 must fail (uncertain egress)
        try:
            signer16.sign_leaf(1, intent1, cert_epoch=1)
            raise AssertionError("pending leaf must not be retried")
        except ValueError:
            controls["pending_leaf_retry_blocked_after_restart"] = True

        # Strict cancellation MUST be refused BOTH by PBFT service AND by local signer!
        sc1_body = {"grant_id": "g16-a", "leaf": 1, "mode": "strict"}
        try:
            c1.propose_and_commit(next_seq(), {"op": "strict_cancel_leaf", "epoch": 1, **sc1_body, "body": sc1_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/strict-cancel/", sc1_body)})
            raise AssertionError("PBFT strict cancel must reject pending leaf")
        except ValueError:
            controls["pbft_strict_cancel_refused_on_pending"] = True
        try:
            signer16.apply_fence(1, "strict")
            raise AssertionError("signer strict cancel must reject pending leaf")
        except ValueError:
            controls["signer_strict_cancel_refused_on_pending"] = True

        # Relaxed irreversible retirement SUCCEEDS and advances to independent fresh leaf 2!
        rr1_body = {"grant_id": "g16-a", "leaf": 1, "mode": "relaxed"}
        exec_cmd(c1, {"op": "relaxed_retire_leaf", "epoch": 1, **rr1_body, "body": rr1_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/relaxed-retire/", rr1_body)}, "relaxed_retire_leaf1")
        relaxed_receipt_leaf1 = signer16.apply_fence(1, "relaxed")
        intent2 = H(b"hbs13/pay/16/leaf2-fresh-after-retire").hex()
        r2_body = {"grant_id": "g16-a", "leaf": 2, "intent": intent2}
        exec_cmd(c1, {"op": "reserve_leaf", "epoch": 1, **r2_body, "body": r2_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", r2_body)}, "reserve_leaf2")
        sig2 = signer16.sign_leaf(2, intent2, cert_epoch=1)
        assert verify_direct_wire(s20, pk20, ctx20, bytes.fromhex(intent2), sig2, wire_len_20_d7)
        c2_body = {"grant_id": "g16-a", "leaf": 2, "intent": intent2, "sig_hash": H(sig2).hex()}
        exec_cmd(c1, {"op": "complete_leaf", "epoch": 1, **c2_body, "body": c2_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/complete/", c2_body)}, "complete_leaf2")

        # 1c. Competing proposals at same seq + PBFT View-Change carrying PrepareCert + Equivocation Fraud Proof!
        seq_contend = next_seq()
        intent_a = H(b"hbs13/contend/A").hex()
        intent_b = H(b"hbs13/contend/B").hex()
        ra_body = {"grant_id": "g16-a", "leaf": 3, "intent": intent_a}
        rb_body = {"grant_id": "g16-a", "leaf": 3, "intent": intent_b}
        cmd_a = {"op": "reserve_leaf", "epoch": 1, **ra_body, "body": ra_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", ra_body)}
        cmd_b = {"op": "reserve_leaf", "epoch": 1, **rb_body, "body": rb_body, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", rb_body)}

        # Replicas 0, 1, 2 prepare cmd_a -> forms valid PrepareCert in view 0
        prep_a = c1.broadcast({"action": "prepare", "epoch": 1, "view": 0, "seq": seq_contend, "cmd": cmd_a}, ids=[0, 1, 2])
        prep_cert_a = {str(r): v["sig"] for r, v in prep_a.items() if v.get("ok")}
        assert len(prep_cert_a) == 3

        # Conflicting proposal cmd_b at SAME (epoch=1, view=0, seq=seq_contend) rejected by already-locked replicas 0,1,2!
        prep_b = c1.broadcast({"action": "prepare", "epoch": 1, "view": 0, "seq": seq_contend, "cmd": cmd_b})
        accepted_b = [r for r, v in prep_b.items() if v.get("ok")]
        assert len(accepted_b) == 1 and accepted_b == [3]  # only unlocked replica 3 voted for B; cannot reach Q=3!
        controls["competing_proposal_same_seq_cannot_reach_quorum"] = True

        # Construct real ML-DSA-44 EquivocationFraudProof (simulating Byzantine replica 0 signing both digests)
        byz_p1 = {"cluster": CLUSTER, "phase": "PREPARE", "epoch": 1, "view": 0, "seq": seq_contend, "digest": H_obj({"seq": seq_contend, "cmd": cmd_a}), "rid": 0}
        byz_p2 = {"cluster": CLUSTER, "phase": "PREPARE", "epoch": 1, "view": 0, "seq": seq_contend, "digest": H_obj({"seq": seq_contend, "cmd": cmd_b}), "rid": 0}
        byz_sig1 = prep_cert_a["0"]
        byz_sig2 = mldsa_sign("pbft/e1/n4/r0", b"HBS13/pbft/prepare/", byz_p2)
        fraud_proof_valid = (
            byz_p1["digest"] != byz_p2["digest"]
            and mldsa_verify(c1.pubkeys["0"], b"HBS13/pbft/prepare/", byz_p1, byz_sig1)
            and mldsa_verify(c1.pubkeys["0"], b"HBS13/pbft/prepare/", byz_p2, byz_sig2)
        )
        assert fraud_proof_valid
        controls["equivocation_fraud_proof_verified"] = True

        # Trigger PBFT VIEW-CHANGE (view 0 -> view 1) carrying highest PrepareCert (cmd_a)!
        vc_res = c1.broadcast({"action": "view_change", "new_view": 1, "highest_prepare": {"view": 0, "seq": seq_contend, "digest": byz_p1["digest"], "prepare_cert": prep_cert_a}})
        vc_ok = [r for r, v in vc_res.items() if v.get("ok")]
        assert len(vc_ok) >= c1.q
        c1.view = 1
        # New leader in view 1 commits the carried prepared value cmd_a!
        res_vc_commit = exec_cmd(c1, cmd_a, "reserve_leaf3_after_view_change")
        assert res_vc_commit["view"] == 1
        controls["pbft_view_change_preserves_prepared_command"] = True

        # Sign & complete leaf 0 on the 64-leaf 338B lease too
        intent64_0 = H(b"hbs13/pay/64/leaf0").hex()
        r64_body = {"grant_id": "g64-a", "leaf": 0, "intent": intent64_0}
        exec_cmd(c1, {"op": "reserve_leaf", "epoch": 1, **r64_body, "body": r64_body, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/reserve/", r64_body)}, "reserve_64_leaf0")
        sig64_0 = signer64.sign_leaf(0, intent64_0, cert_epoch=1)
        assert len(sig64_0) == wire_len_16_d7
        assert verify_direct_wire(s16, pk16, ctx16, bytes.fromhex(intent64_0), sig64_0, wire_len_16_d7)
        c64_body = {"grant_id": "g64-a", "leaf": 0, "intent": intent64_0, "sig_hash": H(sig64_0).hex()}
        exec_cmd(c1, {"op": "complete_leaf", "epoch": 1, **c64_body, "body": c64_body, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/complete/", c64_body)}, "complete_64_leaf0")

        # 1d. Partial revocation (< Q votes) leaves grant active; stale snapshot rollback quarantined!
        rev16_body = {"grant_id": "g16-a", "epoch": 1}
        rev16_cmd = {"op": "revoke_grant", "epoch": 1, **rev16_body, "body": rev16_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/revoke/", rev16_body)}
        # Partial prepare on only 2 replicas (< Q=3) cannot commit!
        try:
            c1.propose_and_commit(next_seq(), rev16_cmd, ids=[0, 1])
            raise AssertionError("partial revocation quorum should fail")
        except ValueError:
            controls["partial_revocation_below_quorum_rejected"] = True
        # Advance view so replicas 0,1 can participate cleanly and complete healed revocation on all replicas!
        c1.broadcast({"action": "view_change", "new_view": 2, "highest_prepare": None})
        c1.view = 2
        exec_cmd(c1, rev16_cmd, "revoke_g16_healed_quorum")
        controls["healed_revocation_committed"] = True

        # After revoking g16-a, abandoned leaves [4..16) are permanently stranded and cannot be reserved or re-leased!
        bad_after_rev = {"grant_id": "g16-a", "leaf": 4, "intent": H(b"after-rev").hex()}
        try:
            c1.propose_and_commit(next_seq(), {"op": "reserve_leaf", "epoch": 1, **bad_after_rev, "body": bad_after_rev, "device_sig": mldsa_sign("hbs13/dev16", b"HBS13/reserve/", bad_after_rev)})
            raise AssertionError("revoked grant reserve must fail")
        except ValueError:
            controls["abandoned_lease_reserve_rejected"] = True

        # Replacement device trying to claim abandoned leaves [4, 20) MUST BE REJECTED; fresh [16, 32) SUCCEEDS!
        rep_bad_body = {"key_id": kid20, "grant_id": "g16-rep-bad", "device_pk": dev16_rep_pk_hex, "start": 4, "end": 20, "epoch": 1}
        try:
            c1.propose_and_commit(next_seq(), {"op": "lease_range", "epoch": 1, **rep_bad_body, "body": rep_bad_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", rep_bad_body)})
            raise AssertionError("reallocation of abandoned leaves must fail")
        except ValueError:
            controls["abandoned_leaves_never_reallocated"] = True

        # Snapshot backup of replica 0 before one more commit, then restore old DB to verify NV rollback quarantine!
        c1.stop()
        r0_db = tmp / "pbft_e1_n4_r0.sqlite3"
        r0_bak = tmp / "pbft_e1_n4_r0.bak"
        shutil.copyfile(r0_db, r0_bak)
        c1.start()
        rep_ok_body = {"key_id": kid20, "grant_id": "g16-rep-ok", "device_pk": dev16_rep_pk_hex, "start": 16, "end": 32, "epoch": 1}
        exec_cmd(c1, {"op": "lease_range", "epoch": 1, **rep_ok_body, "body": rep_ok_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", rep_ok_body)}, "lease_16_replacement")
        c1.stop()
        shutil.copyfile(r0_bak, r0_db)
        # Remove WAL/SHM if present so SQLite opens the stale backup cleanly
        for ext in ("-wal", "-shm"):
            p = Path(str(r0_db) + ext)
            if p.exists():
                p.unlink()
        c1.start()
        assert c1.quarantined[0] is True
        st_r0 = c1.rpc(0, {"action": "status"})
        assert not st_r0["ok"] and st_r0["error"] == "quarantined_nv_rollback"
        controls["stale_snapshot_replica_quarantined"] = True

        # Remaining 3 healthy replicas [1, 2, 3] STILL satisfy Q=3 and execute ordered FREEZE_EPOCH!
        freeze1 = exec_cmd(c1, {"op": "freeze_epoch", "epoch": 1}, "freeze_epoch_1_with_r0_quarantined", ids=[1, 2, 3])
        controls["liveness_maintained_with_f1_quarantined"] = True

        # While frozen, new ops MUST be rejected!
        try:
            c1.propose_and_commit(next_seq(), {"op": "revoke_grant", "epoch": 1, "grant_id": "g64-a", "body": {"grant_id": "g64-a", "epoch": 1}, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/revoke/", {"grant_id": "g64-a", "epoch": 1})}, ids=[1, 2, 3])
            raise AssertionError("ops during freeze must fail")
        except ValueError:
            controls["frozen_epoch_blocks_new_ops"] = True

        # =====================================================================
        # ORDERED RECONFIGURATION: Epoch 1 (4/3/1) -> Epoch 2 (7/5/2)
        # =====================================================================
        print("=== Reconfiguration: Epoch 1 (4/3/1) -> Epoch 2 (7/5/2) ===")
        c2 = PbftCluster(tmp, epoch=2, n=7, init_log=committed_log)
        assert len(set(c2.pids)) == 7
        sm_check = AuthStateMachine()
        for sq, cm in committed_log:
            sm_check.apply_ordered_command(sq, cm)
        new_cfg_2 = sm_check.config_digest(2, 7, c2.pubkeys)
        ho_stmt_12 = {
            "cluster": CLUSTER,
            "old_epoch": 1,
            "old_n": 4,
            "new_epoch": 2,
            "new_n": 7,
            "state_root": freeze1["state_root"],
            "journal_head": freeze1["journal_head"],
            "new_config_digest": new_cfg_2,
        }
        old_v12 = c1.broadcast({"action": "sign_handover", "role": "old", "statement": ho_stmt_12}, ids=[1, 2, 3])
        old_votes_12 = {str(r): v["sig"] for r, v in old_v12.items() if v.get("ok")}
        assert len(old_votes_12) == 3

        new_v12 = c2.broadcast({"action": "sign_handover", "role": "new", "statement": ho_stmt_12}, ids=[0, 1, 2, 3, 4])
        new_votes_12 = {str(r): v["sig"] for r, v in new_v12.items() if v.get("ok")}
        assert len(new_votes_12) == 5

        # Interrupted handover negative control: partial new_votes (only 3 < Q_new=5) MUST BE REJECTED!
        partial_cert_12 = {
            "statement": ho_stmt_12,
            "new_config_digest": new_cfg_2,
            "old_pubkeys": c1.pubkeys,
            "new_pubkeys": c2.pubkeys,
            "old_votes": old_votes_12,
            "new_votes": dict(list(new_votes_12.items())[:3]),
        }
        try:
            c1.propose_and_commit(next_seq(), {"op": "install_epoch", "epoch": 1, "new_epoch": 2, "new_n": 7, "handover_cert": partial_cert_12}, ids=[1, 2, 3])
            raise AssertionError("interrupted handover with partial new quorum must fail")
        except ValueError:
            controls["interrupted_handover_partial_quorum_rejected"] = True

        # Full dual-quorum handover installation on Epoch 1 log + transferred to Epoch 2 cluster!
        full_cert_12 = dict(partial_cert_12, new_votes=new_votes_12)
        c1.broadcast({"action": "view_change", "new_view": 3, "highest_prepare": None}, ids=[1, 2, 3])
        c1.view = 3
        ho12_res = exec_cmd(c1, {"op": "install_epoch", "epoch": 1, "new_epoch": 2, "new_n": 7, "handover_cert": full_cert_12}, "install_epoch_1_to_2", ids=[1, 2, 3])
        assert ho12_res["epoch"] == 2 and ho12_res["state_root"] == freeze1["state_root"]
        c1.stop()

        # Re-open Epoch 2 cluster with the installed epoch-2 log & fence signer64 to Epoch 2!
        c2.stop()
        c2 = PbftCluster(tmp, epoch=2, n=7, init_log=committed_log)
        signer64.advance_epoch(2)

        # Cross-epoch delayed certificate from Epoch 1 MUST BE REJECTED by both Epoch 2 cluster & fenced signer64!
        try:
            signer64.sign_leaf(1, H(b"delayed-e1").hex(), cert_epoch=1)
            raise AssertionError("delayed epoch-1 certificate must be rejected at fenced signer")
        except ValueError:
            controls["cross_epoch_delayed_cert_rejected_at_signer"] = True

        delayed_e1_cmd = {"op": "reserve_leaf", "epoch": 1, "grant_id": "g64-a", "leaf": 1, "intent": H(b"delayed-e1").hex(), "body": {"grant_id": "g64-a", "leaf": 1, "intent": H(b"delayed-e1").hex()}, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/reserve/", {"grant_id": "g64-a", "leaf": 1, "intent": H(b"delayed-e1").hex()})}
        try:
            c2.propose_and_commit(next_seq(), delayed_e1_cmd)
            raise AssertionError("stale epoch-1 command must be rejected in epoch 2")
        except ValueError:
            controls["cross_epoch_delayed_vote_rejected_at_committee"] = True

        # Epoch 2 preserves Epoch 1 consumed state: attempting to reuse leaf 0 on g64-a MUST FAIL!
        reuse64_body = {"grant_id": "g64-a", "leaf": 0, "intent": H(b"reuse-leaf0-e2").hex()}
        try:
            c2.propose_and_commit(next_seq(), {"op": "reserve_leaf", "epoch": 2, **reuse64_body, "body": reuse64_body, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/reserve/", reuse64_body)})
            raise AssertionError("consumed leaf 0 must not be reused in epoch 2")
        except ValueError:
            controls["consumed_state_preserved_across_4_to_7_handover"] = True

        # Fresh leaf 1 on g64-a SUCCEEDS in Epoch 2 (7/5/2)!
        intent64_1 = H(b"hbs13/pay/64/leaf1-epoch2").hex()
        r64_1_body = {"grant_id": "g64-a", "leaf": 1, "intent": intent64_1}
        exec_cmd(c2, {"op": "reserve_leaf", "epoch": 2, **r64_1_body, "body": r64_1_body, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/reserve/", r64_1_body)}, "reserve_64_leaf1_e2")
        sig64_1 = signer64.sign_leaf(1, intent64_1, cert_epoch=2)
        assert verify_direct_wire(s16, pk16, ctx16, bytes.fromhex(intent64_1), sig64_1, wire_len_16_d7)
        c64_1_body = {"grant_id": "g64-a", "leaf": 1, "intent": intent64_1, "sig_hash": H(sig64_1).hex()}
        exec_cmd(c2, {"op": "complete_leaf", "epoch": 2, **c64_1_body, "body": c64_1_body, "device_sig": mldsa_sign("hbs13/dev64", b"HBS13/complete/", c64_1_body)}, "complete_64_leaf1_e2")

        # =====================================================================
        # ORDERED RECONFIGURATION: Epoch 2 (7/5/2) -> Epoch 3 (10/7/3)
        # =====================================================================
        print("=== Reconfiguration: Epoch 2 (7/5/2) -> Epoch 3 (10/7/3) ===")
        freeze2 = exec_cmd(c2, {"op": "freeze_epoch", "epoch": 2}, "freeze_epoch_2")
        c3 = PbftCluster(tmp, epoch=3, n=10, init_log=committed_log)
        assert len(set(c3.pids)) == 10
        sm_check2 = AuthStateMachine()
        for sq, cm in committed_log:
            sm_check2.apply_ordered_command(sq, cm)
        new_cfg_3 = sm_check2.config_digest(3, 10, c3.pubkeys)
        ho_stmt_23 = {
            "cluster": CLUSTER,
            "old_epoch": 2,
            "old_n": 7,
            "new_epoch": 3,
            "new_n": 10,
            "state_root": freeze2["state_root"],
            "journal_head": freeze2["journal_head"],
            "new_config_digest": new_cfg_3,
        }
        old_v23 = c2.broadcast({"action": "sign_handover", "role": "old", "statement": ho_stmt_23}, ids=[0, 1, 2, 3, 4])
        old_votes_23 = {str(r): v["sig"] for r, v in old_v23.items() if v.get("ok")}
        new_v23 = c3.broadcast({"action": "sign_handover", "role": "new", "statement": ho_stmt_23}, ids=[0, 1, 2, 3, 4, 5, 6])
        new_votes_23 = {str(r): v["sig"] for r, v in new_v23.items() if v.get("ok")}
        assert len(old_votes_23) == 5 and len(new_votes_23) == 7

        full_cert_23 = {
            "statement": ho_stmt_23,
            "new_config_digest": new_cfg_3,
            "old_pubkeys": c2.pubkeys,
            "new_pubkeys": c3.pubkeys,
            "old_votes": old_votes_23,
            "new_votes": new_votes_23,
        }
        ho23_res = exec_cmd(c2, {"op": "install_epoch", "epoch": 2, "new_epoch": 3, "new_n": 10, "handover_cert": full_cert_23}, "install_epoch_2_to_3")
        assert ho23_res["epoch"] == 3 and ho23_res["state_root"] == freeze2["state_root"]
        c2.stop()

        c3.stop()
        c3 = PbftCluster(tmp, epoch=3, n=10, init_log=committed_log)
        signer64.advance_epoch(3)

        # In Epoch 3 (10/7/3): revoke 64-leaf lease g64-a (stranding [2..64)) and lease fresh [64..128) to replacement!
        rev64_body = {"grant_id": "g64-a", "epoch": 3}
        exec_cmd(c3, {"op": "revoke_grant", "epoch": 3, **rev64_body, "body": rev64_body, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/revoke/", rev64_body)}, "revoke_64_e3")

        rep64_bad = {"key_id": kid16, "grant_id": "g64-rep-bad", "device_pk": dev64_rep_pk_hex, "start": 32, "end": 96, "epoch": 3}
        try:
            c3.propose_and_commit(next_seq(), {"op": "lease_range", "epoch": 3, **rep64_bad, "body": rep64_bad, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", rep64_bad)})
            raise AssertionError("overlapping 64-leaf replacement must fail")
        except ValueError:
            controls["abandoned_64_lease_overlap_rejected_in_epoch3"] = True

        rep64_ok = {"key_id": kid16, "grant_id": "g64-rep-ok", "device_pk": dev64_rep_pk_hex, "start": 64, "end": 128, "epoch": 3}
        exec_cmd(c3, {"op": "lease_range", "epoch": 3, **rep64_ok, "body": rep64_ok, "owner_sig": mldsa_sign("hbs13/owner", b"HBS13/lease/", rep64_ok)}, "lease_64_replacement_e3")

        # Sign leaf 64 on the replacement restricted device in Epoch 3!
        mat64_rep = provision_restricted_lease(s16, sk16, pk16, cache16, 7, 64, 128)
        signer64_rep = RestrictedLeasedSigner(tmp / "dev64_rep.sqlite3", s16, pk16, ctx16, 7, 64, 128, mat64_rep, expected_epoch=3)
        intent64_rep = H(b"hbs13/pay/64-rep/leaf64-epoch3").hex()
        r64_rep_body = {"grant_id": "g64-rep-ok", "leaf": 64, "intent": intent64_rep}
        exec_cmd(c3, {"op": "reserve_leaf", "epoch": 3, **r64_rep_body, "body": r64_rep_body, "device_sig": mldsa_sign("hbs13/dev64-replacement", b"HBS13/reserve/", r64_rep_body)}, "reserve_64rep_leaf64_e3")
        sig64_rep = signer64_rep.sign_leaf(64, intent64_rep, cert_epoch=3)
        assert verify_direct_wire(s16, pk16, ctx16, bytes.fromhex(intent64_rep), sig64_rep, wire_len_16_d7)
        c64_rep_body = {"grant_id": "g64-rep-ok", "leaf": 64, "intent": intent64_rep, "sig_hash": H(sig64_rep).hex()}
        exec_cmd(c3, {"op": "complete_leaf", "epoch": 3, **c64_rep_body, "body": c64_rep_body, "device_sig": mldsa_sign("hbs13/dev64-replacement", b"HBS13/complete/", c64_rep_body)}, "complete_64rep_leaf64_e3")

        # Verify final state consistency across all 10 Epoch-3 OS replicas!
        final_statuses = c3.broadcast({"action": "status"})
        roots_e3 = {v["state_root"] for v in final_statuses.values()}
        heads_e3 = {v["journal_head"] for v in final_statuses.values()}
        assert len(roots_e3) == 1 and len(heads_e3) == 1
        controls["all_10_epoch3_replicas_identical_root_and_head"] = True

        # Measure SQLite persistence write footprint across replicas
        sqlite_bytes_per_config = {
            "N4_Q3_f1_avg_db_bytes": round(sum((tmp / f"pbft_e1_n4_r{i}.sqlite3").stat().st_size for i in range(4)) / 4),
            "N7_Q5_f2_avg_db_bytes": round(sum((tmp / f"pbft_e2_n7_r{i}.sqlite3").stat().st_size for i in range(7)) / 7),
            "N10_Q7_f3_avg_db_bytes": round(sum((tmp / f"pbft_e3_n10_r{i}.sqlite3").stat().st_size for i in range(10)) / 10),
        }

        signer16.close()
        signer64.close()
        signer64_rep.close()
        c3.stop()

    # Aggregate measured latency & wire-byte summaries per committee size (feeds HBS-15!)
    per_config_summary = {}
    for n_cfg in (4, 7, 10):
        rows = [m for m in commit_metrics if m["n"] == n_cfg]
        q_cfg, f_cfg = quorum_params(n_cfg)
        per_config_summary[f"N{n_cfg}_Q{q_cfg}_f{f_cfg}"] = {
            "commits_measured": len(rows),
            "mean_commit_wall_ms": round(sum(r["commit_wall_ms"] for r in rows) / len(rows), 3),
            "max_commit_wall_ms": round(max(r["commit_wall_ms"] for r in rows), 3),
            "mean_cert_verify_ms": round(sum(r["cert_verify_ms"] for r in rows) / len(rows), 3),
            "quorum_commit_sig_bytes": q_cfg * 2420,
            "mean_cmd_bytes": round(sum(r["cmd_bytes"] for r in rows) / len(rows), 1),
        }

    receipt = {
        "schema": "hbs13-ordered-bft-service-receipt",
        "pins": {"espresso": PIN_EV, "shrincs": PIN_SHRINCS},
        "signature_scheme": SCHEME,
        "protocol": "3-phase PBFT-style ordered log (PRE-PREPARE -> PREPARE -> COMMIT) + View-Change + Dual-Quorum Certified Reconfiguration",
        "reconfiguration_chain": ["Epoch 1: N=4, Q=3, f=1", "Epoch 2: N=7, Q=5, f=2", "Epoch 3: N=10, Q=7, f=3"],
        "direct_profiles_exercised": {
            "20_chain_direct": {
                "chains": 20, "sign_links": sign20, "verify_links": v20, "depth_tested": 7,
                "wire_bytes_at_16_leaves": 402, "wire_bytes_at_128_leaves": wire_len_20_d7,
                "lease_size": 16, "restricted_secret_bytes_per_leaf": 16 * (1 + 20), "path_bytes_d7": 16 * 7,
            },
            "16_chain_direct": {
                "chains": 16, "sign_links": sign16, "verify_links": v16, "depth_tested": 7,
                "wire_bytes_at_16_leaves": 338, "wire_bytes_at_128_leaves": wire_len_16_d7,
                "lease_size": 64, "restricted_secret_bytes_per_leaf": 16 * (1 + 16), "path_bytes_d7": 16 * 7,
            },
        },
        "total_ordered_commits": len(committed_log),
        "final_epoch": 3,
        "final_state_root": next(iter(roots_e3)),
        "final_journal_head": next(iter(heads_e3)),
        "separate_fence_receipts": {
            "strict_cancellation_receipt": strict_receipt_leaf0,
            "relaxed_irreversible_retirement_receipt": relaxed_receipt_leaf1,
        },
        "controls": controls,
        "all_controls_passed": all(controls.values()),
        "measured_service_costs_by_config": per_config_summary,
        "sqlite_storage_footprint": sqlite_bytes_per_config,
        "commit_metrics": commit_metrics,
        "hardware_probe": hardware_probe_readonly(),
        "explicit_assumptions": [
            "Non-clonable serialized signer boundary is software-enforced in this fixture (SQLite WAL + simulated NV counter); physical hardware qualification is FALSE.",
            "Restricted per-leaf material assumes an offline honest provisioner that never exposes master SK.seed or SK.prf to the device.",
            "PBFT liveness assumes eventual partial synchrony; safety holds asynchronously up to f < N/3 Byzantine replicas per epoch.",
        ],
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"HBS-13 PASS: {len(committed_log)} ordered PBFT commits across 4/3/1 -> 7/5/2 -> 10/7/3, {len(controls)}/{len(controls)} adversarial controls passed.")
    print("Per-config measured costs:", json.dumps(per_config_summary, indent=2))


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "hbs13-service-receipt.json"
    run_campaign(out)
