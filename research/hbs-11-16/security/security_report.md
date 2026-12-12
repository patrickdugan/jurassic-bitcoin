# HBS-12: Explicit Classical ROM and Adaptive Multi-User QROM Security Analysis for Direct-Rank and Grinding Hash-Based Signatures

**Workstream:** HBS-12 (`research/hbs-11-16-qualification-20261212`, Post-Audit Revision 2)  
**Audited sources:** `shrincs/impl/shrincs.py` (pinned commit `4a01ad55578d83931ffa4b29f6a8931691725a12`), `research/utxo-hbs-04/compact_cached.py`, `research/hbs-05-10/joint/direct.py`, `research/hbs-05-10/frontier.py`, `research/hbs-05-10/restricted.py`, `research/hbs-11-16/scd-receipt.json`  
**Quantitative engine & receipt:** [`security_bounds.py`](security_bounds.py), [`security-receipt.json`](security-receipt.json), [`test_security.py`](test_security.py)

---

## Executive Summary & Strict Epistemic Scope

This report establishes explicit, concrete security bounds in the **Classical Random Oracle Model (Game 1)** and the **Adaptive Multi-User Quantum Random Oracle Model (Game 2)** for the stateful hash-based signature candidates carried by the HBS-11–16 campaign: the **402 B direct-rank 20-chain** and **338 B direct-rank 16-chain** profiles, compared against the **404 B threshold 20-chain**, **293 B 10-bit padded 13-chain**, and **596 B 4-bit reference 32-chain** profiles, together with their interaction with SHRINCS's **5,777 B stateless SLH-DSA fallback branch**.

**Six strictly separated quantities.** No single scalar summarizes these schemes; we keep every quantity explicitly separated:
1. **Functional execution checks** (synthetic test vectors and negative controls): verify encoding/decoding correctness and expose concrete failure modes; they **never** establish cryptographic security.
2. **Combinatorial antichain capacity** $A(n, S, V)$: counts incomparable constant-sum words under simultaneous signing ($S$) and verification ($V$) link budgets; it is a necessary encoding condition, not a security proof.
3. **Grinding signing availability** $(1 - A / 2^{L_{\mathrm{label}}})^{2^{8 c_B}}$: bounds deterministic signing exhaustion; availability is **not** unforgeability. Direct-rank profiles achieve exact failure probability $0$.
4. **Classical ROM unforgeability (EUF-CMA & SUF-CMA)**: evaluated under both a **tight direct-ROM** reduction (chronological distinct-tweak chain induction) and a **conservative modular WOTS+ chain-hybrid** reduction (linear in $L_{\max}$), and under both **strict $PK.\mathrm{seed}$-collision-free** and **multiplicity-2 refined** multi-user accounting.
5. **Unbounded-depth Adaptive Multi-User QROM query unforgeability**: evaluated via the **exact squared-amplitude O2H / Zhandry compressed-oracle bound** (preserving all multiplicative factors and cross terms), separating **tight adaptive direct-QROM** (including adaptive chain suffix reprogramming $\Delta_{\mathrm{chain}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h / N_B}$) from **conservative modular sequential-O2H WOTS+ QROM** (quadratic in $L_{\max}$, $O(\mu L_{\max}^2 q_h^2 / N_B)$), while explicitly cataloging naive distinguishing O2H / GHHM21 / hedged stateless ITSR obstacles.
6. **NIST MAXDEPTH parallel-Grover gate-budget security**: evaluated at $\mathrm{MAXDEPTH} \in \{2^{40}, 2^{64}, 2^{96}\}$ using Zalka's parallel Grover bound on Theorem 2's **full** depth-capped amplitude equation (retaining the unattenuated linear adaptive-reprogramming terms $\Delta_R$ and $\Delta_{\mathrm{chain}}$), juxtaposed cleanly against **pure single-target SHA-256 parallel-Grover attack cost** and AES-128 Category-1 gate references.

**Headline conclusions (all computed to 120-digit `Decimal` / exact integer precision in `security_bounds.py`):**
- **Neither the 402 B nor the 338 B direct-rank profile reaches 128-bit concrete classical multi-user ROM security, 96-bit concrete QROM query security, or 128-bit concrete QROM query security.** With 16-byte nodes ($n_B = 16$), 16-byte $PK.\mathrm{seed}$ ($n_{\mathrm{seed}} = 16$), and 128-bit labels ($L_{\mathrm{label}} = 128$):
  - **Single-user ($U = 1$):** 402 B achieves **124.30 bits** tight / **120.10 bits** modular classical ROM and **60.94 bits** tight-adaptive / **56.13 bits** modular-$L_{\max}^2$ QROM; 338 B achieves **124.30 bits** tight / **118.35 bits** modular classical ROM and **60.94 bits** tight-adaptive / **54.36 bits** modular-$L_{\max}^2$ QROM (the 1.75-bit classical / 1.77-bit modular QROM gap reflects $L_{\max} = 397$ vs $114$).
  - **Global multi-user ($U = 2^{32}, Q_s = 2^{10}, Q_{\mathrm{tot}} = 2^{40}$):** strict $PK.\mathrm{seed}$-collision-free classical ROM collapses to **65.00 bits** ($U(U-1)/2^{129} \approx 2^{-65}$). Under multiplicity-2 refined accounting ($\Pr[\mu \ge 3] \approx 2^{-162.58}$), classical ROM is **123.30 bits** tight / **119.10 bits** modular (402 B) and **123.30 bits** tight / **117.35 bits** modular (338 B); unbounded-depth QROM query security is **60.44 bits** tight-adaptive (both) and **55.63 bits** (402 B) / **53.86 bits** (338 B) modular-$L_{\max}^2$.
  - **NIST MAXDEPTH comparison (attack floor vs reduction ceiling):** Under physical SHA-256 circuit cost ($d_{\mathrm{hash}} = 2^{12}, g_{\mathrm{hash}} = 2^{18}$), the **pure single-target SHA-256 attack floor** is **$2^{118.0}$ / $2^{94.0}$ / $2^{82.0}$** gates at $\mathrm{MAXDEPTH} = 2^{40} / 2^{64} / 2^{96}$, matching Jaques et al. (2020) AES-128 Category-1 attack costs ($2^{116.8} / 2^{92.8} / 2^{82.2}$) within $0.2$–$1.2$ bits. By contrast, Theorem 2's **provable reduction ceilings** drop to **$2^{100.9}$ / $2^{86.9}$ / $2^{78.4}$** gates (tight-adaptive: **3.8–15.9 bits below** Jaques et al., with the 15.9-bit gap at $2^{40}$ caused by the unattenuated adaptive reprogramming terms $\Delta_R + \Delta_{\mathrm{chain}}$) and **$2^{100.0}$ / $2^{77.3}$ / $2^{73.6}$** (402 B modular-$L_{\max}^2$) or **$2^{97.3}$ / $2^{73.7}$ / $2^{71.9}$** (338 B modular-$L_{\max}^2$: **8.6–19.5 bits below** Jaques et al. across 402 B and 338 B).
- **Direct-rank eliminates two structural defects of grinding:** (i) exact **0** signing-failure probability (no counter exhaustion), and (ii) **unique canonical encoding per $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$** (rejecting all $c \neq 0$ and alternate wire lengths), whereas all grinding profiles accept $\approx 998$ (404 B, 596 B) or $\approx 6{,}207$ (293 B) distinct valid non-minimal counters on the exact same $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$, breaking unique-encoding SUF-CMA reductions.
- **293 B 10-bit padded profile explicitly trades reachable cardinality, verification work, and counter wire compatibility for 45–109 bytes of wire savings:** its reachable codebook shrinks to $125{,}892{,}664{,}217{,}542{,}390{,}325{,}166{,}556{,}325{,}003{,}264 \approx 2^{116.59968}$ (**$-5.363$ bits** vs 596 B / 404 B; **$-11.400$ bits** vs full $2^{128}$), a 2-byte counter fails availability catastrophically ($\Pr[\text{fail}_1] \approx 2^{-34.99}$, forcing a 3-byte counter and `H_grind` padding change), $L_{\max} = 1{,}023$ costs **10.00 bits** in modular classical ROM (leaving **52.50 bits** modular-$L_{\max}^2$ QROM at `global_multi_user`), and verification requires **6,651 links** ($5.54\times$ the 402 B profile).
- **Revised direct-rank parameters hitting concrete targets (exact joint-capacity DP, evaluated at `global_multi_user` $U=2^{32}, Q_s=2^{10}, Q_{\mathrm{tot}}=2^{40}$, wire reported at $h=4 / 8 / 10$):**
  - **Strict $\ge 128$-bit multi-user classical ROM:** `tier2` ($n_B = 20\text{ B}, n_{\mathrm{seed}} = 24\text{ B}, L_{\mathrm{label}} = 160$) achieves **129.0 bits** strict / **149.5–150.9 bits** $\mu \le 2$ modular classical ROM and **76.9 bits** tight-adaptive / **70.5–71.9 bits** modular-$L_{\max}^2$ QROM, at **502 / 582 / 623 B** ($n=20, +100\text{ B}$ vs 402 B at $h=4$, $V=3{,}638$) or **582 / 662 / 703 B** ($n=24, +180\text{ B}$ vs 402 B at $h=4$ — still 14 B smaller than 596 B ref, $V=1{,}563$).
  - **~93-bit tight / 86.6–88.7-bit modular QROM (~96-bit asymptotic):** `tier4` ($n_B = 24\text{ B}, n_{\mathrm{seed}} = 32\text{ B}, L_{\mathrm{label}} = 192$) achieves **92.9 bits** tight-adaptive / **86.6–88.7 bits** modular-$L_{\max}^2$ QROM and **182.5–184.6 bits** strict classical ROM, at **698 / 794 / 843 B** ($n=24, +296\text{ B}$ at $h=4$, $V=4{,}120$) or **890 / 986 / 1,035 B** ($n=32, +488\text{ B}$ at $h=4$, $V=1{,}210$).
  - **Strict $\ge 96$-bit concrete QROM (even modular-$L_{\max}^2$!) & ~125-bit tight / 128-bit asymptotic QROM (full 32-byte SHA-256):** `tier5` ($n_B = 32\text{ B}, n_{\mathrm{seed}} = 32\text{ B}, L_{\mathrm{label}} = 256$) achieves **124.8 bits** tight-adaptive / **118.7–120.3 bits** modular-$L_{\max}^2$ QROM and **193.0 bits** strict classical ROM, at **1,186 / 1,314 / 1,379 B** ($n=32, +784\text{ B}$ at $h=4$, $V=5{,}111$) or **1,442 / 1,570 / 1,635 B** ($n=40, +1{,}040\text{ B}$ at $h=4$, $V=1{,}948$). Clearing strict $\ge 128.0$-bit unbounded-depth concrete QROM *after* all proof constants at $n=40$ requires **$n_B \ge 33\text{ B}$** (tight-adaptive: **128.84** strict / **128.34** $\mu_2$) or **$n_B \ge 35\text{ B}$** (modular-$L_{\max}^2$: **131.74** strict / **131.24** $\mu_2$; $n_B = 34\text{ B}$ reaches **127.94** strict at $n=40$) using SHAKE256 or SHA-512.

> **Mandatory Review Disclaimer:** This analysis is an analytical research study under idealized ROM/QROM models and explicit operational invariants. Passing finite tests in `test_security.py` verifies arithmetic, exact receipt-to-report correspondence, and negative controls only; **no production security qualification is granted**, and independent human cryptanalytic review of all reductions and concrete SHA-256 instantiation remains mandatory.

---

## 1. Complete Cryptographic Code & Domain-Separation Audit

Every hash invocation, tweak/ADRS word, key derivation, randomizer derivation, context binding, counter encoding, and stateful–stateless boundary was audited directly against the source implementations (`shrincs.py`, `compact_cached.py`, `joint/direct.py`, `restricted.py`) and verified dynamically via SHA-256 instrumentation in `test_security.py`.

### 1.1 Key Material and Wire Layouts

In `shrincs.py:1688-1742`, `shrincs_keygen(seed: Bytes[48], sf_structure: Bytes[2])` slices a 48-byte seed into three 16-byte secrets/seeds shared across **both** the stateful and stateless components:
- `sk_seed = seed[0:16]` (16 B, WOTS+C / WOTS-TW / FORS chain & leaf preimages via `PRF`)
- `sk_prf  = seed[16:32]` (16 B, randomizer key for both `PRF_msg_sl` and `PRF_msg_sf`)
- `pk_seed = seed[32:48]` (16 B, public salt/tweak prefix for all tweakable hashes)
- `sl_root = xmss_node(sk_seed, 0, 9, pk_seed, 4, 0)` (16 B, top root of 5-layer × height-9 SLH-DSA hypertree, $2^{45}$ FORS leaves)
- `sf_root = fxmss_node(sk_seed, 0, 255, pk_seed, tree_shape, tree_depth)` (16 B, stateful FXMSS root)
- Serialized `sk` (82 B) = `sk_seed || sk_prf || pk_seed || sl_root || sf_structure(2) || sf_root`
- Serialized `pk` (48 B) = `pk_seed || sl_root || sf_root`

Crucially, `pk` commits **neither** `sf_structure` (shape/depth) **nor** WOTS+C profile parameters (`WOTS_C_CHAIN_BITS`, chain count $n$, radices `RAD`, budgets $S, V$). Raw `shrincs_verify` accepts any stateful depth $1 \le d \le 255$ matching `sf_root`, whereas wrapper verifiers pin the depth:
- `compact_cached.py:181-187` (`ProfileVerifier.verify`): checks exact `len(signature) == profile.signature_bytes` and `signature[0] == 255 - profile.depth`, fixing balanced depth $d$ and **disabling stateless fallback** unless a separate fallback verifier is provisioned.
- `joint/direct.py:53-56` (`verify`): checks `len(wire) == 82 + 16*n` and inserts `bytes(2)` at offset 18 (`wire[:18] + bytes(2) + wire[18:]`) before calling `shrincs_verify`. Since `shrincs_verify` checks `17 + ceildiv(min(leaf_depth, 64), 8) + 2 + 16*n + 16*leaf_depth == 84 + 16*n`, i.e. `leaf_index_size + 16*leaf_depth == 65`, this uniquely forces `leaf_depth == 4` and **disables the 5,777 B stateless fallback** on that verifier entry point. Note that for deeper trees ($h > 8$) or widened randomizers ($n_R > 16$, Tiers T2–T5), the hardcoded offset `18` must be parameterized to `1 + n_R + ceildiv(min(h, 64), 8)`.

### 1.2 Exhaustive Audit of All 11 Hash & PRF Calls

All tweakable hash functions and `PRF` share a 64-byte block-0 prefix `pk_seed (16 B) || 0x00^48`, followed by a 22-byte serialized `ADRS` (`height(1) || index(8) || address_type(1) || word1(4) || word2(4) || word3(4)` — byte 9 of `ADRS` is SHA-256 input offset **73**), except `H_grind` which truncates `ADRS` to its leading 10 bytes (`height(1) || index(8) || address_type=22`).

| Function (`shrincs.py` line) | Path | Exact SHA-256 / HMAC-SHA256 Input Layout | Total Input Bytes | Output | Offset 73 (`type`) / Block-0 Pad |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F` (L448) | Both | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| M_1(16)` | `102` | `[:16]` | `0` (`WotsTwHash`), `3` (`ForsTree, h=0`), `16` (`WotsCHash`) |
| `H` (L464) | Both | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| M_2(32)` | `118` | `[:16]` | `2` (`XmssTree`), `3` (`ForsTree, h>=1`), `18` (`FxmssTree`) |
| `T_sl` (L400) | SL | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| M_l(560)` | `646` | `[:16]` | `1` (`WotsTwPk`) |
| `T_sf` (L416) | SF | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| M_l(16n)` | `86 + 16n` | `[:16]` | `17` (`WotsCPk`) |
| `T_k` (L432) | SL | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| M_k(160)` | `246` | `[:16]` | `4` (`ForsRoots`) |
| `H_grind` (L480) | SF | `pk_seed(16) \|\| 0^48 \|\| ADRS[:10](10) \|\| md(32) \|\| 0^8 \|\| ctr(2)`\* | `116` | `[:16]` | `22` (`WotsCGrind`) |
| `PRF` (L497) | Both | `pk_seed(16) \|\| 0^48 \|\| ADRS(22) \|\| sk_seed(16)` | `102` | `[:16]` | `5` (`WotsTwPrf`), `6` (`ForsPrf`), `21` (`WotsCPrf`) |
| `PRF_msg_sl` (L563) | SL | `HMAC(key = sk_prf \|\| 0x00^48, msg = opt_rand(16) \|\| M_ctx)` | inner $\ge 98$, outer `96` | `[:16]` | Inner `0x36^48`, Outer `0x5C^48` |
| `PRF_msg_sf` (L583) | SF | `HMAC(key = sk_prf \|\| 0xFF^48, msg = pk_seed(16) \|\| leaf(9) \|\| M_bnd)` | inner $\ge 107$, outer `96` | `[:16]` | Inner `0xC9^48`, Outer `0xA3^48` |
| `H_msg_sl` (L515) | SL | `sha256(R \|\| pk_seed \|\| sha256(R \|\| pk_seed \|\| sl_root \|\| M_ctx) \|\| 0^4)` | inner $\ge 66$, outer `68` | `32` B (24 B used) | Unpadded `R \|\| pk_seed \|\| ...` |
| `H_msg_sf` (L535) | SF | `sha256(R \|\| pk_seed \|\| sha256(R \|\| pk_seed \|\| sf_root \|\| leaf \|\| M_bnd) \|\| leaf)` | inner $\ge 75$, outer `73` | `32` B (all 32 B $\to$ `H_grind`) | Unpadded `R \|\| pk_seed \|\| ...` |

\*Note: For 3-byte counter profiles (293 B 10-bit padded), `PAPER.md §3` replaces `0^8 || ctr(2)` with `0^7 || ctr(3)` (preserving total length 116 B, modifying profile/context).

Where:
- `M_ctx` (stateless, `slh_dsa_sign:1627`, called from `shrincs_sign:1857` with `sf_root + message`) = `0x00 || len(ctx)(1) || ctx || sf_root(16) || message`.
- `M_bnd` (stateful, `shrincs_sign:1864`) = `0x00 || len(ctx)(1) || ctx || sl_root(16) || message`.
- `leaf` = `leaf_height(1) || leaf_index(8)` (9 B).

### 1.3 Audit Findings: Domain Separation, Direct-Rank Reuse, Cross-Profile Overlap, and Restricted Fixtures

1. **All 12 `ADRS` types are strictly disjoint between stateful and stateless branches:** Stateless uses `{0, 1, 2, 3, 4, 5, 6}`; stateful uses `{16, 17, 18, 21, 22}`. Although `F` and `PRF` share byte length `102`, offset 73 partitions them completely (`{0, 3, 16}` vs `{5, 6, 21}`). The only shared type tag (`SL_FORS_TREE = 3` in `F` and `H`) is doubly separated by `tree_height == 0` vs `>= 1` at bytes 78–81 AND input length `102` vs `118`.
2. **All 5 block-0 padding namespaces are pairwise disjoint:** Tweakable/`PRF` calls put `0x00^48` in bytes 16–63; `PRF_msg_sl` puts `0x36^48` (inner) and `0x5C^48` (outer); `PRF_msg_sf` puts `0xC9^48` (inner) and `0xA3^48` (outer).
3. **HMAC outer-call multi-user separation (`PRF_msg_sf` / `PRF_msg_sl`):** In `shrincs.py:395, 606`, `pk_seed_u` enters only the **inner** SHA-256 call of `PRF_msg_sf`; the **outer** SHA-256 call `sha256((sk_prf_u ^ 0x5C^16) || 0xA3^48 || inner(32))` contains no `pk_seed_u`. Multi-user separation of the outer call relies instead on the secret 256-bit `inner` digest (explicitly accounted for via the negligible outer-separation term $\le \mu Q_{\mathrm{tot}} / (N_{\mathrm{sk}} \cdot 2^{256}) \approx 2^{-344}$ classically). Likewise, in deterministic `PRF_msg_sl` (`opt_rand = pk_seed`), `pk_seed_u` salts the inner call; in hedged `PRF_msg_sl` (`opt_rand` random), multi-user separation of the inner call relies on secret `opt_rand` plus `sf_root_u` inside `M_ctx`.
4. **Message-hash separation and three subtle edge cases:**
   - In hybrid SHRINCS (with `sl_root` present in `M_bnd`), `H_msg_sf` outer is **73 B**, `H_msg_sf` inner is **$\ge 75$ B**, and `H_msg_sl` outer is **68 B** — all strictly distinct, and neither outer length matches any tweakable or HMAC SHA-256 call (`>= 96`).
   - **Edge case 1 (`H_msg_sf`/`H_msg_sl` inner vs block-0 pad calls):** Because `R` is attacker-chosen during verification, bytes `max(n_seed, n_R) .. min(block_bytes, n_R + n_seed + n_B)` of `H_msg_sf` inner contain at least 32 bytes (256 bits) of honest random `(pk_seed, sf_root)` across all SHA-256 tiers ($\le 5U / 2^{256}$ for T0/T1/T4/T5; $\le 5U / 2^{320}$ for T2/T3).
   - **Edge case 2 (`H_msg_sl` inner length 68):** When `len(ctx) + len(message) == 2`, `H_msg_sl` inner has length **68 B**, matching `H_msg_sl` outer (68 B). Collision requires the 32-byte inner SHA-256 digest to match `sl_root || 0x00 || len(ctx) || ctx || sf_root[:14-len(ctx)]` AND the final 4 bytes to equal `0x00^4` (negligible $2^{-256}$).
   - **Edge case 3 (Stateful-only omission of `sl_root` in T0–T4):** If a stateful-only deployment strips `sl_root` from `bound_message` (to match `pk_bytes_stateful_only = n_seed + n_B`), `H_msg_sf` inner minimum length (`59, 67, 75, 83, 91` B for T0–T4) drops below `H_msg_sf` outer length (`73, 81, 85, 89, 97` B), creating a same-length overlap at specific `len(ctx) + len(message)` values (only T5 remains strictly length-separated: `107 > 105` B). Any stateful-only wire spec must either retain a fixed 16–24 B domain constant in `M_bnd` or add an explicit outer-hash domain byte.
5. **Direct-rank (`joint/direct.py`) literally reuses `shrincs.py`'s `H_grind` with `c = 0`:**
   - Line 35 calls `s.H_grind(seed, s.WotsCGrind(h, i), msg, 0)` and interprets its `[:16]` truncated output as a 128-bit big-endian integer `label` for `unrank(rad, v, label)`.
   - **Security consequence:** Even though `H_msg_sf` already outputs 256 bits and `H_grind` runs full SHA-256, `H_grind`'s `[:16]` truncation hard-caps `direct.py`'s label domain at **$L_{\mathrm{label}} = 128$ bits**. Expanding to $L_{\mathrm{label}} \in \{160, 192, 256\}$ bits requires zero additional SHA-256 compression calls in `H_grind`.
6. **CRITICAL AUDIT FINDING — Cross-profile / same-seed catastrophic chain overlap:**
   - `WotsCPrf` (`shrincs.py:343-352`) packs `(tree_shape << 24) + (tree_depth << 16)` and `chain_index`, but **omits** `WOTS_C_CHAIN_BITS`, chain count $n$, `RAD`, $S$, $V$, and any profile commitment; `WotsCHash` (`shrincs.py:336-340`) omits profile, shape, and depth.
   - Sharing a 48-byte seed across any two profiles at the same `(tree_shape, tree_depth)` makes every chain secret start `PRF(...)`, every intermediate chain node `F(...)` up to $\min(r_{1,j}, r_{2,j}) - 1$, and `sl_root` **byte-identical** across profiles (verified live in `test_security.py`). Binding `ctx = profile + pk` into `H_msg_sf` prevents cross-profile replay under distinct keys **but does NOT stop cross-profile chain leakage under a shared seed**. Prevention requires profile-domain-separated seed KDFs or embedding a profile hash into `WotsCPrf`/`WotsCHash`.
7. **Restricted leaf fixtures (`restricted.py:22`) — three audited hazards:**
   - `restricted.py:22` computes `random_key = hmac.digest(sk[16:32], b"HBS08 leaf prf" + bytes([i]), "sha256")[:16]` and calls `PRF_msg_sf(random_key, ...)`.
   - Beyond `bytes([i])` failing with `ValueError` for $i \ge 256$, this prototype introduces two concrete cryptographic hazards (verified in `test_security.py`): (i) `key = sk_prf` is padded with `0x00^48`, **sharing the `PRF_msg_sl` HMAC pad namespace** (`0x36^48` / `0x5C^48`, separated only by message length `15 B` vs `>= 34 B`); and (ii) omitting `pk_seed`, `p.commitment`, and `p.structure` creates an **unsalted multi-target preimage surface on `sk_prf`** if restricted leaf packages are compromised across multiple users, and emits identical leaf PRF keys across profiles under seed reuse. A production restricted-leaf KDF must use a dedicated pad or domain-separated `sk_prf || 0xFE^48` key and include `pk_seed || p.commitment || p.structure || i.to_bytes(8, "big")`.
8. **Stateful–stateless composition & hybrid security ceiling:** Cross-root binding (`sl_root` in `M_bnd`, `sf_root` in `M_ctx`) blocks root substitution (verified live). However, whenever the full hybrid SHRINCS verifier is active, an adversary wins by forging on **either** branch; upgrading only stateful parameters while leaving the stateless fallback at 16-byte nodes caps hybrid security at the 16-byte stateless branch.

---

## 2. Alternate Valid Encodings, Counter Non-Minimality, Free `R`, and EUF-CMA vs SUF-CMA

In **SUF-CMA**, an adversary given $\{(M_k, \mathrm{ctx}_k, \sigma_k)\}$ wins by producing any valid $(M^*, \mathrm{ctx}^*, \sigma^*) \notin \{(M_k, \mathrm{ctx}_k, \sigma_k)\}$, including $M^* = M_k$ with $\sigma^* \neq \sigma_k$.

| Profile | Mode | Counter Bytes $c_B$ | `decode` Injective on Accepted? | Counter Minimality Verified? | Expected Valid Counters per $(M, \mathrm{leaf}, R)$ | Unique Encoding per $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$? | External Amortized `H_msg_sf` Bypass |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **402 B direct-20** | Direct rank | `0` (implicit `0`) | Yes (bijection on $2^{128}$) | Yes (`c != 0` rejected) | **`1`** | **Yes** (mod `F/T_sf/H` SPR) | `1×` |
| **338 B direct-16** | Direct rank | `0` (implicit `0`) | Yes (bijection on $2^{128}$) | Yes (`c != 0` rejected) | **`1`** | **Yes** (mod `F/T_sf/H` SPR) | `1×` |
| **404 B threshold** | Grinding | `2` | Yes (`label < A`) | **No** | **`998.05`** | **No** (broken by non-minimal `c`) | `65,536×` |
| **293 B 10-bit pad** | Grinding | `3` | Yes (zero-padded `base_2b`) | **No** | **`6,206.99`** | **No** (broken by non-minimal `c`) | `16,777,216×` |
| **596 B 4-bit ref** | Grinding | `2` | Yes (bijection on $2^{128}$) | **No** | **`997.87`** | **No** (broken by non-minimal `c`) | `65,536×` |

1. **Counter non-minimality breaks canonicality and unique-encoding SUF-CMA reductions for all grinding profiles:** `wots_c_pubkey_from_sig` never verifies that no $c' < c$ is valid, admitting $\approx 998$ (2-byte counter) or $\approx 6{,}207$ (3-byte counter) valid signatures on the exact same $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$ (demonstrated live in `test_security.py`). Direct-rank (`c=0` implicit & stripped) eliminates this surface completely.
2. **External SUF-CMA adversary (without `sk`) still faces the antichain / target-collision barrier:** Merely swapping $c_1 \to c_2$ without recomputing `chains` is rejected (antichain property: $\exists j: w_2[j] < w_1[j]$). Breaking external SUF-CMA requires either (a) varying free $(R', c') \neq (R_1, c_1)$ on the **same** message $M_1$ until `decode(...) == w_1` (each raw `H_grind` query succeeds with probability $2^{-L_{\mathrm{label}}}$ thanks to injectivity; grinding saves **3× SHA-256 calls** — `H_msg_sf` inner + outer + `H_grind` vs `H_grind` alone — and **4–5× SHA-256 compression blocks** with cached `pk_seed || 0^48` midstate: 1 compression per `c` trial vs `2+2+1=5` blocks for short messages or `1+2+1=4` blocks mutating the last block of a long message), or (b) finding a second preimage in `F`, `T_sf`, or `H`.
3. **Why strict injectivity matters:** Naive `label mod A` would give each word $\approx 2^{L_{\mathrm{label}}} / A$ preimages, reducing both EUF-CMA and SUF-CMA `H_grind` resistance by $6.04$ bits (404 B / 596 B) or $11.40$ bits (293 B). All five audited profiles avoid modulo bias by remaining strictly injective on accepted labels.
4. **Canonical leaf index & flexible-depth internal-node surface:** `shrincs_verify:1946-1951` enforces `leaf_index < 2**leaf_depth`. Raw `shrincs_verify`'s flexible depth exposes $2^h - 1$ internal nodes as `T_sf` preimage targets, domain-separated by `SF_WOTS_C_PK = 17` vs `SF_FXMSS_TREE = 18` and closed outright by depth-pinning wrappers (`ProfileVerifier`, `direct.py`).

---

## 3. Game 1: Classical ROM Multi-User Adaptive EUF-CMA & SUF-CMA

### 3.1 Formal Game Definition

Fix profile parameters $(n, S, V, (r_1, \dots, r_n), L_{\max}, A, L_{\mathrm{label}}, c_B, \mathrm{mode}, n_B, n_{\mathrm{seed}}, n_{\mathrm{sk}}, n_R, n_{\mathrm{md}}, h)$ and optional stateless fallback parameters $(n_{B,\mathrm{sl}}, d_{\mathrm{sl}}=5, H_{\mathrm{sl}}=45, k_{\mathrm{fors}}=10, a_{\mathrm{fors}}=13, L_{\max,\mathrm{sl}}=15)$. Fix exposure $(U, Q_s, Q_{\mathrm{tot}})$ with $U \ge 1$, $Q_s \le 2^h$, $Q_{\mathrm{tot}} \le U \cdot Q_s$, and optional stateless budgets $(Q_{\mathrm{sl}}, Q_{\mathrm{sl,tot}})$.

**Experiment $\mathsf{Exp}^{\mathrm{CL-ROM}}_{\mathrm{goal}}(\mathcal{A})$** ($\mathrm{goal} \in \{\mathrm{EUF\text{-}CMA}, \mathrm{SUF\text{-}CMA}\}$):
1. **Oracle setup:** Sample uniform $\mathsf{RO}: \{0,1\}^* \to \{0,1\}^{256}$ instantiating all 11 hash/PRF functions via their exact §1.2 byte layouts.
2. **Multi-user keygen:** For $u \in \{1, \dots, U\}$, independently sample $(sk_{\mathrm{seed}, u}, sk_{\mathrm{prf}, u}, pk_{\mathrm{seed}, u}) \leftarrow \{0,1\}^{8(2 n_{\mathrm{sk}} + n_{\mathrm{seed}})}$, compute $pk_u = (pk_{\mathrm{seed}, u}, \mathrm{sl\_root}_u, \mathrm{sf\_root}_u)$, initialize $\mathcal{L}_u \gets \emptyset$ and $\mathcal{T}_u \gets \emptyset$, and give $\{pk_u\}_{u=1}^U$ (with provisioned profile commitments) to $\mathcal{A}$.
3. **Adaptive oracle phase:** $\mathcal{A}$ makes at most $q_h$ classical queries to $\mathsf{RO}$, up to $Q_{\mathrm{tot}}$ stateful queries $\mathsf{SignSF}(u, \ell, M, \mathrm{ctx})$, and (in hybrid mode) up to $Q_{\mathrm{sl,tot}}$ deterministic (`opt_rand = None`) stateless queries $\mathsf{SignSL}(u, M, \mathrm{ctx})$:
   - **At-most-once leaf-use invariant:** If $\ell \in \mathcal{L}_u$ or $|\mathcal{L}_u| \ge Q_s$ or $\ell \notin [0, 2^h)$, $\mathsf{SignSF}$ returns $\bot$. Otherwise record $\mathcal{L}_u \gets \mathcal{L}_u \cup \{\ell\}$ before signing:
     - **Direct-rank ($\mathrm{mode}=\mathrm{direct}, A \ge 2^{L_{\mathrm{label}}}, c_B=0$):** Compute $R, md, y = H_{\mathrm{grind}}(\dots, md, 0)$, $w = \mathrm{unrank}(y)$ (exact 0 failures), emit $\sigma$ with stripped implicit $c=0$.
     - **Grinding ($\mathrm{mode}\in\{\mathrm{threshold}, \mathrm{padded}\}, A < 2^{L_{\mathrm{label}}}, c_B \in \{2,3\}$):** Search minimal $c^* \in [0, 2^{8c_B}-1]$ with $\mathrm{decode}(H_{\mathrm{grind}}(\dots, md, c^*)) = w \neq \bot$; return $\bot_{\mathrm{avail}}$ on exhaustion (not a forgery win), else emit $\sigma$ carrying $c^*$.
   - Record $(M, \mathrm{ctx}, \sigma)$ in $\mathcal{T}_u$.
4. **Winning condition:** $\mathcal{A}$ outputs $(u^*, M^*, \mathrm{ctx}^*, \sigma^*)$ passing $\mathsf{Verify}(pk_{u^*}, M^*, \mathrm{ctx}^*, \sigma^*) = 1$ with $\nexists\sigma: (M^*, \mathrm{ctx}^*, \sigma) \in \mathcal{T}_{u^*}$ (EUF-CMA) or $(M^*, \mathrm{ctx}^*, \sigma^*) \notin \mathcal{T}_{u^*}$ (SUF-CMA).

*Query-accounting convention:* We follow the standard convention charging $q_h$ to $\mathcal{A}$'s oracle queries plus `1` final-target check in verification; if a 0-query adversary's full verification cost (up to $V$ calls to `F` and $h$ calls to `H`) were charged outside $q_h$, the `+1` constant offset on `F` and `H` would grow to `V` and `h`. Conversely, charging verification inside $q_h \ge 1$ removes the `0.70`-bit `q_h = 1` offset between `lambda_bit_mw` (`124.30` b) and `lambda_query_slope` (`125.00` b) — both are recorded in `security-receipt.json`.

### 3.2 Theorem 1 (Classical ROM Bounds)

Let $N_{\mathrm{seed}} = 2^{8 n_{\mathrm{seed}}}$, $N_{\mathrm{sk}} = 2^{8 n_{\mathrm{sk}}}$, $N_R = 2^{8 n_R}$, $N_B = 2^{8 n_B}$, $N_{\mathrm{md}} = 2^{8 n_{\mathrm{md}}}$, $D_{\mathrm{label}} = 2^{L_{\mathrm{label}}}$, and $N_{\mathrm{ov}} = 2^{8 \cdot \mathrm{overlap\_bytes}} \ge 2^{256}$. Under the at-most-once leaf invariant, for $\mu = 1$ with $\varepsilon_{\mathrm{kg}}^{\mathrm{strict}} = \frac{U(U-1)}{2 N_{\mathrm{seed}}} + \frac{5U}{N_{\mathrm{ov}}} + \frac{Q_{\mathrm{tot}}}{N_{\mathrm{sk}} 2^{256}}$ (strict collision-free) OR $\mu = 2$ (for $U > 1$) with $\varepsilon_{\mathrm{kg}}^{\mu_2} = \frac{\binom{U}{3}}{N_{\mathrm{seed}}^2} + \frac{5U}{N_{\mathrm{ov}}} + \frac{2 Q_{\mathrm{tot}}}{N_{\mathrm{sk}} 2^{256}}$ (multiplicity-2 refined):

$$\mathsf{Adv}^{\mathrm{CL\text{-}ROM}}_{\mathrm{stateful}}(\mathcal{A}) \le \varepsilon_{\mathrm{kg}} + \mu \left(\underbrace{\frac{2 q_h}{N_{\mathrm{sk}}}}_{\text{PRF + PRF}_{\text{msg}}} + \underbrace{\frac{q_h}{N_R}}_{\text{pre-sign } R} + \underbrace{\frac{\kappa_F (q_h+1)}{N_B}}_{F\text{ DM-PRE/SPR}} + \underbrace{\frac{q_h+1}{N_B}}_{T_{\mathrm{sf}}\text{ DM-SPR}} + \underbrace{\frac{q_h+1}{N_B}}_{H\text{ DM-SPR}} + \underbrace{\frac{q_h+1}{N_{\mathrm{md}}}}_{H_{\mathrm{msg,sf}}\text{ TCR}} + \underbrace{\frac{q_h+1}{D_{\mathrm{label}}}}_{H_{\mathrm{grind}}\text{ rank-hit}}\right)$$

where $\kappa_F = 2$ in the **tight direct-ROM** reduction (by chronological first-hit induction across distinct-tweak steps `F_0, ..., F_{L-1}`, collapsing $\sum_k q_k / N_B \le q_h / N_B$ for guessing and $\le q_h / N_B$ for collisions) and $\kappa_F = L_{\max} + 1$ in the **conservative modular black-box WOTS+** reduction ($L_{\max} - 1$ `DM-UD` hybrids + `DM-PRE` + `DM-SPR`).

- **Composed hybrid stateless branch (deterministic `PRF_msg_sl`, `opt_rand = None`):** adds
  $$\varepsilon_{\mathrm{sl}}^{\mathrm{CL}} = \mu \left((q_h + 1) \cdot \varepsilon_{\mathrm{FORS,mu}}(U, Q_{\mathrm{sl}}, Q_{\mathrm{sl,tot}}) + \frac{\kappa_{\mathrm{sl}}(q_h + 1)}{2^{8 n_{B,\mathrm{sl}}}} + \frac{q_h}{N_R} + \frac{(q_h + Q_{\mathrm{sl,tot}})^2}{2^{257}}\right),$$
  with $\kappa_{\mathrm{sl}} = 5$ (tight) or $L_{\max,\mathrm{sl}} + 4 = 19$ (modular), and **provable multi-user FORS expectation upper bound**:
  $$\mathbb{E}\!\left[\max_{1 \le u \le U} \hat{\varepsilon}_u\right] \le \mathbb{E}\!\left[\sum_{u=1}^U \hat{\varepsilon}_u\right] = \sum_{u=1}^U \varepsilon_{\mathrm{FORS},1}(q_u) \le \min\!\left(U, \frac{Q_{\mathrm{sl,tot}}}{Q_{\mathrm{sl}}}\right) \cdot \varepsilon_{\mathrm{FORS},1}(Q_{\mathrm{sl}}),$$
  where the final step follows from convexity of $\varepsilon_{\mathrm{FORS},1}(q)$ with $\varepsilon_{\mathrm{FORS},1}(0) = 0$ on $0 \le q \le 2^{40}$ (verified directly in `test_security.py`). Exact values: $2^{-171.00}$ (`single_user_16`), $2^{-147.00}$ (`wallet_fleet`), $2^{-135.00}$ (`global_multi_user`), and $2^{-130.2377}$ (`global_multi_user_sl_max`, active factor $1$). Because `H_msg_sl` has **no leaf tweak**, the $q_h / N_R$ pre-query partition holds **only** because deterministic `PRF_msg_sl` maps each distinct $(u, M_{\mathrm{ctx}})$ to a unique $R$; in **hedged** mode (`opt_rand` random, allowing $Q_{\mathrm{sl}}$ repeated signings of identical $(u, M)$), this degrades to $\mu Q_{\mathrm{sl}} q_h / N_R$ (**88 bits** at $Q_{\mathrm{sl}} = 2^{40}, N_R = 2^{128}$, logged separately in `security-receipt.json`).
- **Proof sketch & leaf-reuse catastrophe:** Identical hop structure (keygen hygiene $\to$ salted `PRF`/`PRF_msg_sf` inner + hidden-inner-digest outer separation $\to$ disjoint-leaf $R$ freshness $\to$ unused-leaf / distinct-word antichain / same-word injective `H_grind` case split). Violating the at-most-once leaf invariant allows immediate external forgery without `sk_seed` (demonstrated live in `test_security.py`).

---

## 4. Game 2: Adaptive Multi-User QROM EUF-CMA & SUF-CMA

### 4.1 Formal Game Definition

**Experiment $\mathsf{Exp}^{\mathrm{QROM}}_{\mathrm{goal}}(\mathcal{A})$** equips $\mathcal{A}$ with quantum superposition access $O_{\mathsf{RO}}: |x, y\rangle \mapsto |x, y \oplus \mathsf{RO}(x)\rangle$ for at most $q_h$ total quantum queries (depth $\le D_{\max}$ in MAXDEPTH mode), while all keygen outputs, up to $Q_{\mathrm{tot}}$ stateful signing queries (enforcing $\ell \notin \mathcal{L}_u$), optional deterministic stateless queries, and the final forgery $(u^*, M^*, \mathrm{ctx}^*, \sigma^*)$ are classical.

### 4.2 Theorem 2 (Exact Squared-Amplitude Adaptive Multi-User QROM Bounds)

Following Zhandry's compressed-oracle framework (CRYPTO 2019), Ambainis–Hamburg–Unruh one-sided search O2H (CRYPTO 2019, Thm. 3), and Hülsing–Kudinov (ASIACRYPT 2022), we preserve **every** O2H multiplicative factor and cross term in amplitude form before squaring. Let $\varepsilon_{\mathrm{kg}}$ and $\mu \in \{1, 2\}$ be as in Theorem 1 (strict vs $\mu \le 2$), and define the Game-4 compressed-oracle multi-target distinct-tweak search bound $P_4(q_h) = A_2 (q_h + 1)^2$ with:
$$A_2 = \mu \left(\frac{32}{N_B} + \frac{8}{N_{\mathrm{md}}} + \frac{8}{D_{\mathrm{label}}}\right) \quad \left[\;+ \;\mu \left(8 \cdot \varepsilon_{\mathrm{FORS,mu}} + \frac{40}{2^{8 n_{B,\mathrm{sl}}}}\right) \text{ if hybrid}\right],$$
covering `F` DM-PRE/SPR (`16/N_B`), `T_sf` (`8/N_B`), `H` (`8/N_B`), `H_msg_sf` (`8/N_md`), and injective `H_grind` (`8/D_label`).

Define the amplitude-drift terms across the three game hops:
1. **Combined salted PRF one-sided search O2H hop** (`PRF` on `0x00^48`, `PRF_msg_sf` inner on `0xC9^48`, and in deterministic hybrid mode `PRF_msg_sl` inner on `0x36^48` — mutually disjoint pad namespaces, each matching $\le \mu$ users' secret key per query):
   $$\Delta_{\mathrm{PRF}}(q_h) = 2 q_h \sqrt{\frac{\mu}{N_{\mathrm{sk}}}}.$$
2. **Adaptive $R_k$ compressed-oracle freshness hop** across $Q_{\mathrm{tot}}$ distinct leaves (plus $Q_{\mathrm{sl,tot}}$ distinct deterministic $(u, M_{\mathrm{ctx}})$ pairs in hybrid mode):
   $$\Delta_R(q_h) = 2 \sqrt{\frac{\mu Q_{\mathrm{tot}} q_h}{N_R}} \quad \left[\;+ \; 2 \sqrt{\frac{\mu Q_{\mathrm{sl,tot}} q_h}{N_R}} \text{ if deterministic hybrid}\right].$$
   *(In hedged stateless mode allowing repeat-message signing, the stateless term worsens to $2\sqrt{\mu Q_{\mathrm{sl}} Q_{\mathrm{sl,tot}} q_h / N_R}$, becoming vacuous at $q_h = 2^{48}$ when $Q_{\mathrm{sl}} = Q_{\mathrm{sl,tot}} = 2^{40}$; tracked separately as an obstacle in `security-receipt.json`.)*
3. **WOTS+C chain decoupling hop (two rigorously proved regimes):**
   - **Tight adaptive direct-QROM (compressed-oracle suffix reprogramming):** Decouple all unrevealed chain nodes at keygen; at each signing query $k \in \{1, \dots, Q_{\mathrm{tot}}\}$ on distinct leaf $(u_k, \ell_k)$, program the revealed chain suffix $\{(j, t, x_{k,j,t}) : s_{k,j} \le t < a_j\}$ into `F`. Because prior `F` database entries partition across distinct leaves ($\sum_k e_k \le q_h$), Cauchy–Schwarz across the $Q_{\mathrm{tot}}$ adaptive queries yields:
     $$\Delta_{\mathrm{chain}}^{\mathrm{tight}}(q_h) = 2 \sqrt{\frac{\mu Q_{\mathrm{tot}} q_h}{N_B}} \quad \left[\;+ \; 2 \sqrt{\frac{\mu \, d_{\mathrm{sl}} Q_{\mathrm{sl,tot}} q_h}{2^{8 n_{B,\mathrm{sl}}}}} \text{ if hybrid, } d_{\mathrm{sl}} = 5\right].$$
   - **Conservative modular WOTS+ chain-hybrid QROM (sequential one-sided search O2H, QUADRATIC in $L_{\max}$):** Decouple all $L_{\max} - 1$ chain steps sequentially at keygen via $L_{\max} - 1$ one-sided search O2H hops (avoiding adaptive $Q_{\mathrm{tot}}$ chain reprogramming, but summing amplitude drifts over $L_{\max} - 1$ hops):
     $$\Delta_{\mathrm{chain}}^{\mathrm{mod}}(q_h) = 2 (L_{\max} - 1) q_h \sqrt{\frac{\mu}{N_B}} \quad \left[\;+ \; 2 (L_{\max,\mathrm{sl}} - 1) q_h \sqrt{\frac{\mu}{2^{8 n_{B,\mathrm{sl}}}}} \text{ if hybrid}\right].$$

**Theorem 2 (Exact Squared-Amplitude QROM Bound):** Combining all hops in amplitude form yields, for BOTH tight-adaptive ($\Delta_{\mathrm{chain}} = \Delta_{\mathrm{chain}}^{\mathrm{tight}}$) and modular-$L_{\max}^2$ ($\Delta_{\mathrm{chain}} = \Delta_{\mathrm{chain}}^{\mathrm{mod}}$):
$$\mathsf{Adv}^{\mathrm{QROM}}(\mathcal{A}) \le \varepsilon_{\mathrm{kg}} + \left(\sqrt{P_4(q_h)} + \Delta_{\mathrm{PRF}}(q_h) + \Delta_R(q_h) + \Delta_{\mathrm{chain}}(q_h)\right)^2 = \varepsilon_{\mathrm{kg}} + \left(\alpha \, q_h + \beta \sqrt{q_h} + \gamma\right)^2,$$
where $\gamma = \sqrt{A_2}$, and:
- *Tight-adaptive:* $\alpha_{\mathrm{tight}} = \sqrt{A_2} + 2\sqrt{\mu/N_{\mathrm{sk}}}$, $\beta_{\mathrm{tight}} = 2\sqrt{\mu Q_{\mathrm{tot}}/N_R} + 2\sqrt{\mu Q_{\mathrm{tot}}/N_B}$ (+ hybrid terms).
- *Modular-$L_{\max}^2$:* $\alpha_{\mathrm{mod}} = \sqrt{A_2} + 2\sqrt{\mu/N_{\mathrm{sk}}} + 2(L_{\max}-1)\sqrt{\mu/N_B}$ (+ hybrid terms), $\beta_{\mathrm{mod}} = 2\sqrt{\mu Q_{\mathrm{tot}}/N_R}$ (+ hybrid term). Notice $\alpha_{\mathrm{mod}}^2 = \Theta(\mu L_{\max}^2 / N_B)$ — **quadratic in $L_{\max}$**!

*Corollary (Cauchy–Schwarz linearized upper bound):* Applying $(a+b+c+d)^2 \le 2a^2 + 6b^2 + 6c^2 + 6d^2$ ($\frac{1}{2}+\frac{1}{6}+\frac{1}{6}+\frac{1}{6}=1$) gives the valid linearized bound $\varepsilon_{\mathrm{kg}} + 2 P_4(q_h) + \frac{24\mu q_h^2}{N_{\mathrm{sk}}} + \frac{24\mu Q_{\mathrm{tot}} q_h}{N_R} + \frac{24\mu Q_{\mathrm{tot}} q_h}{N_B}$ (stateful tight-adaptive), always $\ge$ the exact squared-amplitude bound (verified in `test_security.py`). Evaluating the exact squared-amplitude formula $F(u^2) = \varepsilon_{\mathrm{kg}} + (\alpha u^2 + \beta u + \gamma)^2$ ($u = \sqrt{q_h}$) directly is strictly tighter while preserving every cross term; moreover $F(u^2)/u^2 = \varepsilon_{\mathrm{kg}}/u^2 + (\alpha u + \beta + \gamma/u)^2$ is strictly convex on $u > 0$, so Micciancio–Walter $\lambda_{\mathrm{bit}} = \min_{1 \le q \le q_1} \log_2(q / F(q)) = \min(-\log_2 F(1), \log_2 q_1)$ is exact in closed form.

### 4.3 NIST MAXDEPTH Parallel-Grover Model (Full Depth-Capped Amplitude Equation)

Under circuit depth cap $D_{\max} \in \{2^{40}, 2^{64}, 2^{96}\}$, $P$ parallel quantum processors each execute at most $q_{\mathrm{ser}} = \max(1, D_{\max} / d_{\mathrm{hash}})$ sequential oracle queries ($q_{\mathrm{tot}} = P \cdot q_{\mathrm{ser}}$). In Zalka's parallel model, quadratic Grover amplitudes scale as $\sqrt{q_{\mathrm{tot}} \cdot \min(q_{\mathrm{tot}}, q_{\mathrm{ser}})}$, **whereas the linear adaptive-reprogramming amplitude $\beta \sqrt{q_{\mathrm{tot}}}$ (combined compressed-oracle database size across all $P$ processors) is NOT attenuated by $q_{\mathrm{ser}}$**:
$$\mathsf{Adv}^{\mathrm{MD}}(q_{\mathrm{tot}}, q_{\mathrm{ser}}) \le \varepsilon_{\mathrm{kg}} + \left(\alpha \sqrt{q_{\mathrm{tot}} \cdot \min(q_{\mathrm{tot}}, q_{\mathrm{ser}})} + \beta \sqrt{q_{\mathrm{tot}}} + \gamma\right)^2.$$
In the depth-bounded regime ($q_{\mathrm{tot}} > q_{\mathrm{ser}}$), setting $\mathsf{Adv}^{\mathrm{MD}} = 1$ yields the exact breaking query budget:
$$q_{\mathrm{break}} = \left(\frac{\sqrt{1 - \varepsilon_{\mathrm{kg}}} - \gamma}{\alpha \sqrt{q_{\mathrm{ser}}} + \beta}\right)^2, \qquad G_{\mathrm{break}} = q_{\mathrm{break}} \cdot g_{\mathrm{hash}}.$$
At `MAXDEPTH = 2^40` with physical SHA-256 cost ($d_{\mathrm{hash}} = 2^{12}, g_{\mathrm{hash}} = 2^{18} \implies q_{\mathrm{ser}} = 2^{28}$) and $Q_{\mathrm{tot}} = 2^{40}$, $\beta_{\mathrm{tight}}$ exceeds $\alpha_{\mathrm{tight}}\sqrt{q_{\mathrm{ser}}}$ by $> 30\times$, pulling the 402 B tight-adaptive reduction ceiling down to **$2^{100.9}$ gates** (compared to **$2^{118.0}$ gates** for the pure single-target SHA-256 parallel-Grover attack floor without proof constants, vs Jaques et al. AES-128's **$2^{116.8}$ gates**). Notably, for short-chain 596 B ($L_{\max} = 15$) at `MAXDEPTH = 2^40`, up-front modular decoupling ($\beta_{\mathrm{mod}}$ has no $\Delta_{\mathrm{chain}}$) achieves **$2^{102.3}$ gates** vs tight-adaptive's **$2^{100.9}$ gates** — both are valid upper bounds, so up-front decoupling beats lazy suffix reprogramming when $L_{\max}$ is tiny and $q_{\mathrm{ser}} \ll Q_{\mathrm{tot}}$.

---

## 5. Exhaustive Catalog of Reduction Gaps & Tightness Obstacles

| # | Obstacle / Reduction Gap | Affected Regimes / Profiles | Quantitative Impact (16 B baseline, $U=2^{32}, Q_{\mathrm{tot}}=2^{40}$) | Resolution / Mitigation |
| :-: | :--- | :--- | :--- | :--- |
| **G1** | **Unbounded-depth Grover on 16 B nodes & 128 b labels** | All 5 existing profiles (`n_B=16, L_label=128`) | Caps QROM at **60.44 b** tight-adaptive (**52.50–58.32 b** modular-$L_{\max}^2$); vacuous at $q_h \ge 2^{64}$ | Enlarge $n_B, n_R, n_{\mathrm{sk}}, L_{\mathrm{label}}$ to 24 B / 192 b (~93 b tight) or 32 B / 256 b (~125 b tight) |
| **G2** | **Multi-user $PK.\mathrm{seed}$ birthday collision** ($U(U-1)/2^{8 n_{\mathrm{seed}}+1}$) | Multi-user $n_{\mathrm{seed}} = 16$ (`wallet_fleet`, `global_multi_user`) | Caps **strict** classical ROM at **89.00 b** ($U=2^{20}$) and **65.00 b** ($U=2^{32}$) | Increase $n_{\mathrm{seed}}$ to **24 B** (129.0 b strict, **+0 B sig**, +8 B PK) or **32 B** (193.0 b strict); or use $\mu \le 2$ refined bound |
| **G3** | **Modular WOTS+ $L_{\max}$ (CL) & $L_{\max}^2$ (QROM) chain-hybrid loss + chain image shrinkage** | Long-chain compact profiles: 338 B ($L_{\max}=397$), 293 B ($L_{\max}=1{,}023$), 402 B ($L_{\max}=114$) | Loses $\log_2(L_{\max}+1)$ b in modular CL (**6.85 / 8.64 / 10.00 b** for 402/338/293 B) and **full $\log_2(L_{\max})$ b** in modular-$L_{\max}^2$ QROM (**55.63 / 53.86 / 52.50 b** at `global_multi_user`); $\mathbb{E}[|(F^k)^{-1}(x_k)|] = k+1$ shrinks chain image by $\approx 2/(k+2)$ | Use tight adaptive compressed-oracle suffix reprogramming (trades $L_{\max}^2$ for $\Delta_{\mathrm{chain}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h / N_B}$), or increase $n$ / $n_B$ |
| **G4** | **Adaptive reprogramming dominance at low MAXDEPTH** ($\beta\sqrt{q_{\mathrm{tot}}}$ unattenuated by $q_{\mathrm{ser}}$) | Multi-user $Q_{\mathrm{tot}} = 2^{40}$ at `MAXDEPTH = 2^40` ($q_{\mathrm{ser}} = 2^{28}$) | Drops 16 B tight-adaptive reduction ceiling from $2^{118.0}$ (attack floor) to **$2^{100.9}$ gates** (**15.9 b below** Jaques20 AES-128) | Widen $n_R, n_B$ (`tier2` reaches $2^{132.9}$ gates at MD-$2^{40}$; `tier5` reaches $2^{228.9}$) |
| **G5** | **Naive distinguishing O2H square-root loss** ($2 q_h / 2^{4 n_{\mathrm{sk}}}$) | Any modular QROM proof using distinguishing PRF game hops | At $q_h = 2^{48}, n_{\mathrm{sk}} = 16$: `naive_prf_distinguishing_o2h` $= 3.05 \times 10^{-5}$ ($2^{-15.0}$) vs `delta_prf_sq_mu1` $= 9.31 \times 10^{-10}$ ($2^{-30.0}$) — **15.0-bit** loss | Use combined one-sided search O2H inside squared-amplitude bound (Theorem 2) |
| **G6** | **Naive GHHM21 distinguishing reprogramming & hedged stateless repeat-message ITSR** | Multi-user QROM at $Q_{\mathrm{tot}} = 2^{40}, n_R = 16$ | At $q_h = 2^{48}$: naive GHHM21 $\frac{3}{2} Q_{\mathrm{tot}}\sqrt{q_h/N_R} \ge 1.0$ (**vacuous**); tight dist. GHHM21 $= 1.43 \times 10^{-6}$ (19.4 b); **hedged stateless repeat-message ITSR** $\ge 1.0$ (**vacuous** at $Q_{\mathrm{sl}}=Q_{\mathrm{sl,tot}}=2^{40}$, and drops CL to **88 b**) | Use direct compressed-oracle DM-TCR + deterministic `PRF_msg_sl` (`opt_rand = None`), and widen $n_R$ |
| **G7** | **Zhandry $8\times$ constant & O2H amplitude cross-term overhead** | All QROM targets, including 24 B (96 b) and 32 B (128 b) | Costs **~3.16 b** tight-adaptive (**~7.7–9.3 b** modular-$L_{\max}^2$) in QROM: T4 (`24 B`) reaches **92.9 b** tight (not 96.0); T5 (`32 B`) reaches **124.8 b** tight (not 128.0) | Strictly clearing $\ge 128.0$ b at $n=40$ requires **$n_B \ge 33\text{ B}$** (tight) or **$n_B \ge 35\text{ B}$** (modular-$L_{\max}^2$) via SHAKE256/SHA-512 |
| **G8** | **Counter non-minimality breaking unique-encoding SUF-CMA** | All grinding profiles: 404 B (`~998`), 596 B (`~998`), 293 B (`~6,207` valid ctrs) | Deterministic canonicality failure on fixed $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$; unique-encoding SUF-CMA reduction fails | Use direct-rank ($c=0$ implicit & stripped) or enforce costly counter-minimality verification |
| **G9** | **Cross-profile same-seed chain overlap & `restricted.py` unsalted `sk_prf`** | Multi-profile shared-seed deployments; `restricted.py:22` leaf PRF KDF | **Total break** under shared seed (identical chain starts & intermediate nodes); unsalted `sk_prf` + `PRF_msg_sl` pad sharing in `restricted.py:22` | Mandatory profile-keyed seed KDF or profile digest in `WotsCPrf`/`WotsCHash`; salt restricted-leaf KDF with `pk_seed \|\| profile` |
| **G10** | **Stateless fallback ceiling & leaf-reuse catastrophe** | Hybrid verifier with un-upgraded 16 B stateless branch; any state rollback | Hybrid QROM capped at **60.03–60.05 b** tight; leaf reuse enables instant external forgery without `sk_seed` | Co-upgrade stateless branch (or disable fallback as `direct.py`/`compact_cached.py` do); enforce monotonic state service (HBS-13) |

---

## 6. Concrete Security Frontiers for Existing Profiles

### 6.1 Effective Concrete Security Bits ($\lambda_{\mathrm{bit}}$, Micciancio–Walter $\inf_{q_h} \log_2(q_h / \mathsf{Adv}(q_h))$)

Every cell below is verified directly against `security-receipt.json` (`ts` = tight-strict, `ms` = modular-strict, `tm2` = tight $\mu \le 2$, `mm2` = modular $\mu \le 2$; QROM modular uses the provable $L_{\max}^2$ sequential-O2H bound):

| Profile (wire at $h=4$, $L_{\max}$) | Exposure Regime ($U, Q_s, Q_{\mathrm{tot}}$) | CL-ROM `ts` / `ms` (bits) | CL-ROM `tm2` / `mm2` (bits) | CL Hybrid `mm2` (bits) | QROM `ts` / `ms` (bits) | QROM `tm2` / `mm2` (bits) | QROM Hybrid `tm2` / `mm2` (bits) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **402 B direct-20** ($L_{\max}=114$) | `single_user_16` ($1, 16, 16$) | 124.30 / 120.10 | 124.30 / 120.10 | 119.88 | 60.94 / 56.13 | 60.94 / 56.13 | 60.55 / 55.95 |
| **402 B direct-20** ($L_{\max}=114$) | `wallet_fleet` ($2^{20}, 256, 2^{28}$) | 89.00 / 89.00 | 123.30 / 119.10 | 118.88 | 60.94 / 56.13 | 60.44 / 55.63 | 60.05 / 55.45 |
| **402 B direct-20** ($L_{\max}=114$) | `global_multi_user` ($2^{32}, 2^{10}, 2^{40}$) | **65.00** / **65.00** | **123.30** / **119.10** | 118.88 | **60.94** / **56.13** | **60.44** / **55.63** | 60.05 (60.03\*) / 55.45 |
| **338 B direct-16** ($L_{\max}=397$) | `single_user_16` ($1, 16, 16$) | 124.30 / 118.35 | 124.30 / 118.35 | 118.28 | 60.94 / 54.36 | 60.94 / 54.36 | 60.55 / 54.30 |
| **338 B direct-16** ($L_{\max}=397$) | `wallet_fleet` ($2^{20}, 256, 2^{28}$) | 89.00 / 89.00 | 123.30 / 117.35 | 117.28 | 60.94 / 54.36 | 60.44 / 53.86 | 60.05 / 53.80 |
| **338 B direct-16** ($L_{\max}=397$) | `global_multi_user` ($2^{32}, 2^{10}, 2^{40}$) | **65.00** / **65.00** | **123.30** / **117.35** | 117.28 | **60.94** / **54.36** | **60.44** / **53.86** | 60.05 (60.03\*) / 53.80 |
| **404 B threshold** ($L_{\max}=91$) | `single_user_16` ($1, 16, 16$) | 124.30 / 120.41 | 124.30 / 120.41 | 120.14 | 60.94 / 56.44 | 60.94 / 56.44 | 60.55 / 56.23 |
| **404 B threshold** ($L_{\max}=91$) | `global_multi_user` ($2^{32}, 2^{10}, 2^{40}$) | 65.00 / 65.00 | 123.30 / 119.41 | 119.14 | 60.94 / 56.44 | 60.44 / 55.94 | 60.05 (60.03\*) / 55.73 (55.72\*) |
| **293 B 10-bit pad** ($L_{\max}=1023$) | `single_user_16` ($1, 16, 16$) | 124.30 / 116.99 | 124.30 / 116.99 | 116.97 | 60.94 / 53.00 | 60.94 / 53.00 | 60.55 / 52.98 |
| **293 B 10-bit pad** ($L_{\max}=1023$) | `global_multi_user` ($2^{32}, 2^{10}, 2^{40}$) | 65.00 / 65.00 | 123.30 / 115.99 | 115.97 | 60.94 / 53.00 | 60.44 / 52.50 | 60.05 (60.03\*) / 52.48 |
| **596 B 4-bit ref** ($L_{\max}=15$) | `single_user_16` ($1, 16, 16$) | 124.30 / 122.64 | 124.30 / 122.64 | 121.68 | 60.94 / 58.82 | 60.94 / 58.82 | 60.55 / 57.94 |
| **596 B 4-bit ref** ($L_{\max}=15$) | `global_multi_user` ($2^{32}, 2^{10}, 2^{40}$) | 65.00 / 65.00 | 123.30 / 121.64 | 120.68 (120.67\*) | 60.94 / 58.82 | 60.44 / 58.32 | 60.05 (60.03\*) / 57.43 |

\*Parenthetical values correspond to `global_multi_user_sl_max` ($Q_{\mathrm{sl}} = Q_{\mathrm{sl,tot}} = 2^{40}$ deterministic stateless fallback). `single_user_256` matches `single_user_16` to 2 decimal places.

### 6.2 Advantage Margins ($-\log_2 \mathsf{Adv}$) & NIST MAXDEPTH Gates (`global_multi_user`, $U=2^{32}, Q_{\mathrm{tot}}=2^{40}$)

| Profile | Classical ROM (`ts` / `mm2` bits at $q_h = 2^{64}, 2^{80}, 2^{96}, 2^{112}, 2^{128}$) | QROM (`ts` / `mm2` bits at $q_h = 2^{40}, 2^{48}, 2^{56}, 2^{64}, 2^{80}, 2^{96}$) | NIST MAXDEPTH Phys. Gates ($\log_2 G$, tight-adapt / mod-$L_{\max}^2$ at $D_{\max}=2^{40}, 2^{64}, 2^{96}$) |
| :--- | :--- | :--- | :--- |
| **402 B direct-20** | `60.9/56.1` \| `45.0/40.1` \| `29.0/24.1` \| `13.0/8.1` \| `0.0/0.0` | `40.8/31.2` \| `25.8/15.3` \| `9.9/0.0` \| `0.0/0.0` \| `0.0/0.0` \| `0.0/0.0` | `100.9/100.0` \| `86.9/77.3` \| `78.4/73.6` |
| **338 B direct-16** | `60.9/54.3` \| `45.0/38.3` \| `29.0/22.3` \| `13.0/6.3` \| `0.0/0.0` | `40.8/27.7` \| `25.8/11.7` \| `9.9/0.0` \| `0.0/0.0` \| `0.0/0.0` \| `0.0/0.0` | `100.9/97.3` \| `86.9/73.7` \| `78.4/71.9` |
| **404 B threshold** | `60.9/56.4` \| `45.0/40.4` \| `29.0/24.4` \| `13.0/8.4` \| `0.0/0.0` | `40.8/31.9` \| `25.8/15.9` \| `9.9/0.0` \| `0.0/0.0` \| `0.0/0.0` \| `0.0/0.0` | `100.9/100.4` \| `86.9/77.9` \| `78.4/73.9` |
| **293 B 10-bit pad** | `60.9/53.0` \| `45.0/37.0` \| `29.0/21.0` \| `13.0/5.0` \| `0.0/0.0` | `40.8/25.0` \| `25.8/9.0` \| `9.9/0.0` \| `0.0/0.0` \| `0.0/0.0` \| `0.0/0.0` | `100.9/94.8` \| `86.9/71.0` \| `78.4/70.5` |
| **596 B 4-bit ref** | `60.9/58.5` \| `45.0/42.5` \| `29.0/26.5` \| `13.0/10.5` \| `0.0/0.0` | `40.8/36.5` \| `25.8/20.6` \| `9.9/4.6` \| `0.0/0.0` \| `0.0/0.0` \| `0.0/0.0` | `100.9/102.3` \| `86.9/82.6` \| `78.4/76.3` |
| *Pure 16 B SHA-256 attack floor* | *(128-bit single-target preimage)* | *(64-bit unbounded Grover query)* | *`118.0` \| `94.0` \| `82.0` (no proof constants)* |
| *AES-128 Cat-1 attack ref* | *(128-bit single-target key search)* | *(64-bit unbounded Grover query)* | *Jaques20: `116.8` \| `92.8` \| `82.2` (NIST Call: `130` \| `106` \| `86`)* |

*(Note: For 596 B at `MAXDEPTH = 2^40`, modular-$L_{\max}^2$ `102.3` exceeds tight-adaptive `100.9` because up-front decoupling over $L_{\max} = 15$ avoids the $Q_{\mathrm{tot}} = 2^{40}$ lazy suffix-reprogramming term when $q_{\mathrm{ser}} = 2^{28}$; both are valid upper bounds.)*

### 6.3 Strongest Defensible Concrete Security Claims for 402 B and 338 B Direct-Rank Profiles

Conditional on the **at-most-once leaf-use invariant**, **independent per-user/per-profile uniform seeds**, and **authenticated profile provisioning**:
- **402 B direct-rank 20-chain (`n=20, S=1063, V=1200, L_max=114`):**
  - *Availability:* Exact **0** signing failure probability ($A > 2^{128}$).
  - *SUF-CMA canonicality:* **Unique** valid encoding per $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$ modulo `F`/`T_sf`/`H` SPR; external SUF-CMA matches EUF-CMA bounds.
  - *Classical ROM:* **124.30 bits** tight / **120.10 bits** modular (single-user); **123.30 bits** tight / **119.10 bits** modular at $U = 2^{32}$ under $\mu \le 2$ refinement (**65.00 bits** if strict zero $PK.\mathrm{seed}$ collisions are required).
  - *Adaptive QROM (unbounded depth):* **60.94 bits** tight-adaptive / **56.13 bits** modular-$L_{\max}^2$ (single-user); **60.44 bits** tight-adaptive / **55.63 bits** modular-$L_{\max}^2$ at $U = 2^{32}, Q_{\mathrm{tot}} = 2^{40}$.
  - *NIST MAXDEPTH:* Pure SHA-256 attack floor ($2^{118.0}/2^{94.0}/2^{82.0}$ gates) matches Jaques et al. AES-128 ($2^{116.8}/2^{92.8}/2^{82.2}$), while Theorem 2's provable ceilings sit **3.8–15.9 bits below** Jaques et al. (tight-adaptive) and **8.6–16.8 bits below** (modular-$L_{\max}^2$). **Strictly short of** 128-bit classical multi-user ROM, 96-bit QROM, and 128-bit QROM.
- **338 B direct-rank 16-chain (`n=16, S=3152, V=3200, L_max=397`):**
  - *Availability & SUF-CMA canonicality:* Exact **0** failure probability and unique encoding per $(pk, M, \mathrm{ctx}, \mathrm{leaf}, R)$, saving **64 B** vs 402 B at $2.67\times$ verification links ($3{,}200$ vs $1{,}200$).
  - *Classical ROM & QROM:* Identical **tight** bounds to 402 B (**123.30 b** classical $\mu \le 2$, **60.44 b** tight-adaptive QROM), but **1.75 bits weaker in modular classical ROM** (**117.35 b** vs 119.10) and **1.77 bits weaker in modular-$L_{\max}^2$ QROM** (**53.86 b** vs 55.63) due to its longer maximum chain length ($L_{\max} = 397$ vs $114$).

### 6.4 Confirmation of the 293 B Profile's Reachable-Cardinality Trade-Off

Exact arithmetic confirms that the **293 B 10-bit padded 13-chain profile** (`n=13, S=6648, V=6651, L_max=1023, c_B=3`) explicitly sacrifices reachable codebook size, signing availability compatibility, modular reduction tightness, and verifier efficiency to save **45 B** vs 338 B, **109 B** vs 402 B, and **303 B** vs 596 B:
- **Reachable cardinality loss:** $A_{293} = 125{,}892{,}664{,}217{,}542{,}390{,}325{,}166{,}556{,}325{,}003{,}264 \approx 2^{116.59968}$, losing **5.36303 bits** relative to the 596 B reference ($2^{121.96271}$) and 404 B threshold ($2^{121.96297}$), and **11.40032 bits** relative to the full $2^{128}$ direct-rank label domain.
- **Raw-query vs codebook-only distinction:** Because zero-padded `base_2b` is injective on $\{0,1\}^{128}$, a single raw `H_grind` query still hits a fixed target word with probability $2^{-128}$. In the **abstract codebook-only model** (or under modulo reduction), security drops directly to **116.60 bits** classical (**58.30 bits** codebook birthday / QROM).
- **2-byte counter failure forcing 3-byte wire/hash fork:** With mean $2{,}702.96$ grinding trials per signature ($p = 3.70 \times 10^{-4}$), a 2-byte counter (`65,536` trials) fails with probability **$2.94 \times 10^{-11} \approx 2^{-34.99}$ per signature** (lifetime union bound over $2^{40}$ requests $= 32.31 > 1$, failing completely). Expanding to 3 counter bytes restores availability ($\Pr[\text{fail}_1] \le 6.93 \times 10^{-2697} \approx 2^{-8956.45}$, floor-rounded `-log2 = 8956.447`), but requires modifying `H_grind` padding (`0^7 || ctr(3)`), leaves **$\approx 6{,}207$ non-minimal valid counters** per $(M, \mathrm{leaf}, R)$, pays a **10.00-bit** modular classical penalty (and leaves **52.50 bits** modular-$L_{\max}^2$ QROM at `global_multi_user`), and costs **6,651 verification links** ($5.54\times$ the 402 B profile; $27.71\times$ the 596 B reference).

---

## 7. Revised Direct-Rank Parameter Candidates (Exact Joint-Capacity DP)

Using exact grouped inclusion-exclusion `joint_capacity(n, S, V)` (cross-verified against `scd.py` sliding-window DP for all $V \le 6{,}000$), we evaluate symmetric direct-rank candidates ($A(n, S, V) \ge 2^{L_{\mathrm{label}}}$, $c_B = 0$, exact 0 signing failure, unique canonical encoding) across $n_B \in \{16, 20, 24, 32\}$ B, $n_{\mathrm{seed}} \in \{16, 24, 32\}$ B, $L_{\mathrm{label}} \in \{128, 160, 192, 256\}$ b, and $n \in \{16, 20, 24, 32, 40\}$ chains ($n_R = n_{\mathrm{sk}} = n_B$, evaluated at `global_multi_user`: $U = 2^{32}, Q_s = 2^{10}, Q_{\mathrm{tot}} = 2^{40}$, stateful-only). Wire bytes are reported at $h=4$ (16 leaves), $h=8$ (256 leaves), and **$h=10$** (1,024 leaves, matching `global_multi_user` $Q_s = 2^{10}$ with `idx_bytes = 2`, which adds `2*n_B + 1` bytes over $h=8$).

| Tier ($n_B / n_{\mathrm{seed}} / L_{\mathrm{label}}$) | $n$ | $S = \lceil T/2 \rceil$ | $V = \lfloor T/2 \rfloor$ | $L_{\max}$ | Wire $h=4$ ($\Delta$ vs 402 B) | Wire $h=8 / 10$ (B) | CL MU `ms`/`mm2` (b) | QROM MU `ts`/`ms` (b) | MD-$2^{40} / 2^{64}$ Gates (tight; atk-$2^{64}$) | Target Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **T0:** `16B / 16B / 128b` | 16 | 3,176 | 3,176 | 397 | 338 ($-64$) | 402 / 435 | 65.0 / 117.3 | 60.9 / 54.4 | 100.9 / 86.9 (94.0) | Baseline (fails 128b CL & 96b QROM) |
| **T0:** `16B / 16B / 128b` | 20 | 1,126 | 1,125 | 113 | 402 ($+0$) | 466 / 499 | 65.0 / 119.1 | 60.9 / 56.1 | 100.9 / 86.9 (94.0) | Baseline (fails 128b CL & 96b QROM) |
| **T1:** `16B / 24B / 128b` | 20 | 1,126 | 1,125 | 113 | **402** ($+0$) | 466 / 499 | **120.1** / 119.1 | 60.9 / 56.1 | 100.9 / 86.9 (94.0) | Fixes 65b $PK.\mathrm{seed}$ cliff (+0 B sig, +8 B PK) |
| **T2:** `20B / 24B / 160b` | 16 | 13,960 | 13,960 | 1,745 | 422 ($+20$) | 502 / 543 | **129.0** / 147.2 | 76.9 / 68.2 | 132.9 / 118.9 (126.0) | Meets 128b CL MU (high $V$) |
| **T2:** `20B / 24B / 160b` | **20** | **3,638** | **3,638** | **364** | **502** ($+100$) | **582 / 623** | **129.0** / **149.5** | **76.9** / **70.5** | **132.9 / 118.9** (126.0) | **Recommended 128b CL MU (compact)** |
| **T2:** `20B / 24B / 160b` | **24** | **1,564** | **1,563** | **131** | **582** ($+180$) | **662 / 703** | **129.0** / **150.9** | **76.9** / **71.9** | **132.9 / 118.9** (126.0) | **Recommended 128b CL MU (fast, <596 B ref at $h=4$)** |
| **T2:** `20B / 24B / 160b` | 32 | 584 | 583 | 37 | 742 ($+340$) | 822 / 863 | 129.0 / 152.6 | 76.9 / 73.7 | 132.9 / 118.9 (126.0) | Meets 128b CL MU (ultra-fast verify) |
| **T3:** `24B / 24B / 192b` | 24 | 4,120 | 4,120 | 344 | 698 ($+296$) | 794 / 843 | 129.0 / 181.6 | 92.9 / 86.6 | 164.9 / 150.9 (158.0) | ~93b tight / 86.6b mod QROM (96b asymp.) |
| **T4:** `24B / 32B / 192b` | **24** | **4,120** | **4,120** | **344** | **698** ($+296$) | **794 / 843** | **182.5** / **181.6** | **92.9** / **86.6** | **164.9 / 150.9** (158.0) | **~93b tight QROM + >180b CL MU (compact)** |
| **T4:** `24B / 32B / 192b` | **32** | **1,210** | **1,210** | **76** | **890** ($+488$) | **986 / 1,035** | **184.6** / **183.7** | **92.9** / **88.7** | **164.9 / 150.9** (158.0) | **~93b tight QROM, matches 402 B verify work** |
| **T4:** `24B / 32B / 192b` | 40 | 612 | 611 | 31 | 1,082 ($+680$) | 1,178 / 1,227 | 185.8 / 184.8 | 92.9 / 89.9 | 164.9 / 150.9 (158.0) | ~93b tight QROM (very fast verify) |
| **T5:** `32B / 32B / 256b` | 20 | 121,050 | 121,049 | 12,105 | 802 ($+400$) | 930 / 995 | 193.0 / 221.7\* | 124.8 / 113.4 | 228.9 / 214.7 (222.0) | Impractical chain work ($V > 10^5$) |
| **T5:** `32B / 32B / 256b` | 24 | 28,419 | 28,419 | 2,369 | 930 ($+528$) | 1,058 / 1,123 | 193.0 / 221.7\* | 124.8 / 115.8 | 228.9 / 214.7 (222.0) | Heavy verify ($V \approx 2.8 \times 10^4$) |
| **T5:** `32B / 32B / 256b` | **32** | **5,111** | **5,111** | **320** | **1,186** ($+784$) | **1,314 / 1,379** | **193.0** / **221.7\*** | **124.8** / **118.7** | **228.9 / 214.7** (222.0) | **Strict >96b QROM (~125b tight / 118.7b mod)** |
| **T5:** `32B / 32B / 256b` | **40** | **1,948** | **1,948** | **98** | **1,442** ($+1{,}040$) | **1,570 / 1,635** | **193.0** / **221.7\*** | **124.8** / **120.3** | **228.9 / 214.7** (222.0) | **Recommended full SHA-256 QROM candidate** |

\*Tier 5 `CL MU mm2` is flat at `221.7` across all $n \in \{16, 20, 24, 32, 40\}$ because Micciancio–Walter $\lambda_{\mathrm{bit}}$ at $q_h = 1$ is capped by the constant 256-bit block-0 pad overlap term $5U / 2^{256} = 2^{-221.68}$ (whereas `lambda_break_half` scales with $L_{\max}$ across `236.8–247.3` bits). All 30 tier $\times n$ grid combinations are stored in `security-receipt.json`.

**Key architectural observations on the revised candidates:**
1. **Zero new hash primitive required up to Tier 5:** SHA-256 natively outputs 32 B and block 0 accommodates 32 B `pk_seed` and 32 B `sk_prf` with 32 B of distinct padding remaining; Tiers T0–T5 use unmodified SHA-256 (widening output slices from `[:16]` to `[:20]`, `[:24]`, `[:32]`).
2. **Exact concrete threshold for strict $\ge 128.0$-bit unbounded-depth QROM:** Because Zhandry's $8\times$ constant and the squared-amplitude O2H cross terms subtract ~3.16 bits tight (~7.7–9.3 bits modular-$L_{\max}^2$), Tier 5 (`32 B`) clears the **96-bit concrete QROM** target with >22 bits of margin even under modular-$L_{\max}^2$, while sitting at **124.84 bits** tight (**120.34 bits** modular-$L_{\max}^2$ at $n=40$). Exact `strict_128b_qrom_xof_threshold` evaluation at $n = 40$ (with SHAKE256/SHA-512, $n_{\mathrm{md}} = n_B$, 128-byte block 0) shows that strictly clearing $\ge 128.0$ bits requires **$n_B \ge 33\text{ B}$** (264 b: **128.84** strict / **128.34** $\mu_2$) under the **tight-adaptive** bound, and **$n_B \ge 35\text{ B}$** (280 b: **131.74** strict / **131.24** $\mu_2$; $n_B = 34\text{ B}$ reaches **127.94** strict / **127.44** $\mu_2$ at $n=40$ due to $L_{\max}$ growing to $130$) under the **modular-$L_{\max}^2$** bound.
3. **Mandatory stateless co-upgrade & wire parameterization:** Any hybrid deployment of Tiers T2–T5 must co-upgrade the stateless SLH-DSA branch (`sl_node_bytes`, FORS $(k, a, H_{\mathrm{sl}})$, `WOTS-TW`), parameterize `direct.py`'s header offset to `1 + n_R + ceildiv(min(h, 64), 8)`, and retain a domain-separating constant if `sl_root` is ever omitted from `bound_message` (§1.3 edge case 3).

---

## 8. Verification & Reproducibility Summary

All bounds, domain-separation assertions, cross-profile shared-seed controls, `restricted.py` pad/salt controls, SUF-CMA counter-malleability controls, leaf-reuse forgery controls, receipt replays, and automated report-to-receipt table cross-checks were executed deterministically with `PYTHONDONTWRITEBYTECODE=1` and `python -B`:

| Artifact / Command | Verification Scope | Result / Hash |
| :--- | :--- | :--- |
| `python -B security_bounds.py --write` & replay | Exact 120-digit bounds across 5 existing profiles $\times$ 5 exposure regimes $\times$ classical/QROM/MAXDEPTH + 30 revised DP candidates + XOF 128 b threshold | **PASS** — `security-receipt.json` SHA-256: `8f76736863fad4588a88205c94b05e644b4dd09781499bfa85ef6b85dca9afdc` (1,004,214 B) |
| `python -B test_security.py` | 14 tests: `scd-receipt.json` & `frontier.json` exact cross-check; 293 B 2B-vs-3B tail check; monotonicity & squared-amplitude / Cauchy–Schwarz / $L_{\max}^2$ / MAXDEPTH $c_1$ / FORS convexity invariants; XOF $n_B \ge 33 / 35$ threshold; live `shrincs.py` SHA-256 domain-separation & cross-root audit; cross-profile shared-seed & `restricted.py` unsalted pad-sharing controls; SUF-CMA non-minimal counter malleability on grinding vs direct-rank rejection; external leaf-reuse forgery without `sk_seed`; exact receipt replay & automated `security_report.md`-vs-`security-receipt.json` consistency audit | **PASS (14/14, 0 skipped)** |

**Open items requiring independent human review:**
1. Independent cryptanalytic verification of the exact squared-amplitude compressed-oracle reduction (Theorem 2, including adaptive chain suffix reprogramming $\Delta_{\mathrm{chain}}^{\mathrm{tight}}$ and deterministic-vs-hedged stateless ITSR) and concrete SHA-256 Merkle–Damgård properties beyond idealized ROM/QROM.
2. Specification of an authenticated profile-binding wire/key format embedding a profile digest into `WotsCPrf`/`WotsCHash` (and salting restricted-leaf PRF keys), parameterized header offsets for $h > 8$ and $n_R > 16$, and co-specified stateless fallback parameters for Tiers T2–T5.
3. Composition with the authenticated statefulness service (HBS-13), authorization transition proofs (HBS-14), and enforceable settlement predicates (HBS-16), since any violation of the at-most-once leaf-use invariant invalidates Theorems 1 and 2 immediately.
