# JB-PQBIND01: Scoped Hash-Adaptor Signatures (`KEYTYPE 0x51`) on Local Bitcoin Core 31.1 Testnet4

Branch: `research/jb-pqbind-01` (stacked on `research/jb-fad05-bitvm-enforcement`).
Oracle: unmodified Bitcoin Core `/Satoshi:31.1.0/` (`testnet4` tip `165026`, hash `000000006495cee44c8a48a821b2749156f0fc6d52ae137a5b035360e7822eb4`; plus isolated Core 31.1 regtest `generateblock` consensus proof).

## Mechanism Summary

`BIP-PQBIND` defines an unallocated 33-byte BIP 342 Tapscript / BIP 360 P2MR unknown-key type `0x51 || K` for `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD`:

```
K = TaggedHash("PQBIND/Key/v1", flags_1 || wots_pk_32 || adaptor_hash_32 || output_commit_32)
```

- **Locked sighash mode (`flags & 0x03`)**: `0x00` (`SIGHASH_DEFAULT`), `0x01` (`ALL|ACP`, mandatory `in_idx == 0`), `0x02` (`SINGLE|ACP`, mandatory `in_idx < len(vout)`).
- **Constant-time WOTS+C (`HAS_WOTS`)**: $n=16$ B tweakable SHA-256 chains, $w=64$, $L=27$, fixed digit sum $S=851$ (exact 850 chain hashes/input; 469 B without adaptor, 501 B with 32 B adaptor — single Tapscript stack element $\le 520$ B).
- **Adaptor & output binding (`HAS_ADAPTOR`, `HAS_OUT_COMMIT`)**: 33 B witness for keyless oracle-covenant leaves (`HAS_WOTS=0`); `output_commit` reuses BIP 341 `sha_outputs` (`DEFAULT`/`ALL|ACP`) or `SHA256(vout[in_idx])` (`SINGLE|ACP`).

## Local Testnet4 Policy Findings (`/Satoshi:31.1.0/`, Height `165026`)

Source UTXO: `8f9ce3863d474d998008edd66224c28b565e916cddefb83dc48cf7e35920fcb9:2` (`99,294` sats, `1,284` confirmations, wallet `lt-dlc-batcher`). Nothing broadcast (`testmempoolaccept` package evaluation).

Receipts:
- Default policy: [`docs/JB-PQBIND01-testnet4-default.json`](JB-PQBIND01-testnet4-default.json)
- Miner opt-in (`-acceptnonstdtxn=1`): [`docs/JB-PQBIND01-testnet4-nonstd.json`](JB-PQBIND01-testnet4-nonstd.json)
- Core 31.1 consensus block proof: [`docs/JB-PQBIND01-core31-consensus.json`](JB-PQBIND01-core31-consensus.json)

| Flow | Fund (default) | Spend (default policy) | Spend (`-acceptnonstdtxn=1`) | Spend (Core 31.1 block) | `PQBIND` verifier | Size / WOTS+C |
|---|---|---|---|---|---|---|
| **Flow 1**: 4-leaf P2TR PQ-DLC (3-of-4 keyless quorum + `ALL\|ACP` sponsor) | **ACCEPT** (173 vB) | Reject: `DISCOURAGE_UPGRADABLE_PUBKEYTYPE` | Reject: `DISCOURAGE_UPGRADABLE_PUBKEYTYPE` | **MINED** (260 vB) | **ACCEPT** | 33 B / oracle, 0 hashes |
| **Flow 2**: 3-party `SINGLE\|ACP` batch netting + sponsor w/ change | **ACCEPT** (259 vB) | Reject: `bad-witness-nonstandard` (>80 B) | Reject: `DISCOURAGE_UPGRADABLE_PUBKEYTYPE` | **MINED** (757 vB) | **ACCEPT** | 501 B / input, 2,550 hashes, 0.48–0.65 ms sign |
| **Flow 3**: 2-stage PQ Vault (Cold `ALL\|ACP` → 12-block `CSV` → mature spend) | **ACCEPT** (173 vB) | Reject: `bad-witness-nonstandard` (>80 B) | Reject: `DISCOURAGE_UPGRADABLE_PUBKEYTYPE` | **MINED** (298 + 227 vB) | **ACCEPT** | 469 B, 850 hashes, 0.49 ms sign |
| **Flow 4**: Pure SHA-256 P2TR oracle equivocation slash bond | **ACCEPT** (141 vB) | **ACCEPT** (134 vB) | **ACCEPT** (134 vB) | **MINED** (134 vB) | n/a (pure SHA-256) | 6 opcodes |

### Key Empirical Core 31.1 Policy Findings

1. **Exact 80 B Tapscript stack item policy cliff:** Probed on live Core 31.1 testnet4 with `OP_DROP OP_1`: `33 B → allowed`, `80 B → allowed`, `81 B → bad-witness-nonstandard`, `469 B / 520 B → bad-witness-nonstandard`. `-acceptnonstdtxn=1` lifts this cap. Keyless PQ-DLC oracle witnesses (`33 B`) already clear `IsWitnessStandard`; WOTS+C single-element witnesses (`469–501 B`) require either an `IsWitnessStandard` exemption for `KEYTYPE 0x51` or chunking into $\le 80$ B stack elements.
2. **Non-liftable mempool soft-fork guard:** Just as `SCRIPT_VERIFY_CONST_SCRIPTCODE` remained active under `-acceptnonstdtxn=1` in `JB-FAD05`, `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE` remains active in Core 31.1 mempool even with `-acceptnonstdtxn=1`, while **block consensus** (`generateblock`) accepts all 4 flows verbatim.

## Differential & Soft-Fork Containment Matrix ($V(\text{PQBIND}) \subsetneq V(\text{Core 31.1})$)

| Control | Attack / Mutation | Core 31.1 Block | `BIP-PQBIND` | Result |
|---|---|---|---|---|
| `CE1` | Unauthorized payout redirect on keyless PQ-DLC | ACCEPT | **REJECT** (key commitment mismatch) | Soft-fork restriction |
| `CE2` | Sighash flag byte mutation (`0x15 → 0x14`) | ACCEPT | **REJECT** (WOTS+C off-sum) | Soft-fork restriction |
| `CE3` | Cross-input removal under `SIGHASH_DEFAULT` | ACCEPT | **REJECT** (WOTS+C off-sum) | Soft-fork restriction |
| `CE4` | Witness mutation txid invariance | `txid ==` | `wtxid !=` | Non-malleable txid |
| `CE5` | Single-fraud 1-sat payout shave on PQ-DLC | ACCEPT | **REJECT** (key commitment mismatch) | Soft-fork restriction |
| `ADV-6` | Twin-UTXO `ALL\|ACP` placed at `in_idx = 1` | ACCEPT | **REJECT** (`MODE_ALL_ACP requires in_idx==0`) | Soft-fork restriction |
| `ADV-7` | `SINGLE\|ACP` out-of-range (`in_idx=1 >= len(vout)=1`) | ACCEPT | **REJECT** (`MODE_SINGLE_ACP out-of-range`) | Soft-fork restriction |
| `ADV-8a` | WOTS+C off-sum counter mutation ($\sum d_i \ne 851$) | ACCEPT | **REJECT** (digit sum $\ne 851$) | Soft-fork restriction |
| `ADV-8b` | Corrupted oracle adaptor preimage | ACCEPT | **REJECT** (key commitment mismatch) | Soft-fork restriction |
| `CORE-CTRL-1` | Corrupted Taproot control-block parity | **REJECT** | **REJECT** (commitment mismatch) | Baseline parity |
| `CORE-CTRL-2` | Premature CLTV refund (`locktime < tip+144`) | **REJECT** | **REJECT** (`OP_CLTV unsatisfied`) | Baseline parity |
| `CORE-CTRL-3` | Oversized witness item (`529 B > 520 B`) | **REJECT** | **REJECT** (`> 520 B`) | Baseline parity |
| `CORE-CTRL-4` | Premature 12-block CSV spend (`sequence=2`) | **REJECT** | **REJECT** (`OP_CSV unsatisfied`) | Baseline parity |

## Reproduce

```bash
python -m unittest discover -s tests -p test_jb_pqbind.py -v
python scripts/jb_pqbind_testnet4.py --cookie /path/to/testnet4/.cookie --wallet lt-dlc-batcher --output /tmp/pqbind-tn4.json
python scripts/jb_pqbind_consensus_check.py
```
