# Independent Adversarial Cryptographic Review of HBS-12

**Reviewed Artifacts:**
- `research/hbs-11-16/security/security_report.md`
- `research/hbs-11-16/security/security_bounds.py`
- `research/hbs-11-16/security/security-receipt.json` (verified SHA-256: `3f0bd3b6d4c0eafce86a04d7ae54a63cb2956266a7c6280f98f1cafe41ea9999`, 680,163 B)
- `research/hbs-11-16/security/test_security.py` (executed live with `PYTHONDONTWRITEBYTECODE=1 python -B`: 10/10 passed in 140.9 s)

**Cross-Checked Pinned Sources:**
- `hbs-deps/shrincs/impl/shrincs.py` (verified `HEAD = 4a01ad55578d83931ffa4b29f6a8931691725a12`)
- `research/hbs-05-10/joint/direct.py`
- `research/utxo-hbs-04/compact_cached.py`
- `research/hbs-05-10/restricted.py` (note: located under `research/hbs-05-10/`, not `research/utxo-hbs-03/`, correctly cited at `security_report.md:4`)
- `research/hbs-05-10/frontier.py`, `research/hbs-05-10/joint/study.py`, `research/hbs-11-16/scd-receipt.json`

---

## Verdict: `REVISIONS_REQUIRED`

The HBS-12 analysis has strong engineering discipline—its live code audit, strict six-way epistemic separation, exact integer/120-digit combinatorial & availability arithmetic, and headline qualitative conclusions are sound and honest. **However, it cannot be approved as written (`REVISIONS_REQUIRED`)** due to **4 critical mathematical/reduction bugs** in the QROM, MAXDEPTH, and hybrid-stateless bounds, **7 moderate audit/modeling gaps**, and **9 concrete transcription/rounding/arithmetic errors** in `security_report.md` (several disagreeing with `security-receipt.json` by up to `0.16`–`2.0` bits or citing fabricated comparison values).

**Impact on headline qualitative conclusions:** Every qualitative negative conclusion **survives intact and becomes strictly sharper** once corrected:
- Neither 402 B nor 338 B reaches 128-bit concrete multi-user classical ROM, 96-bit QROM, or 128-bit QROM (in fact, `MAXDEPTH = 2^40` physical gate security for 402 B drops from `111.2` bits to **`103.0` bits** under Theorem 2's own `c1` term and **`101.0` bits** with corrected O2H constants—**13.8–15.8 bits below** Jaques et al. AES-128, not 5.6 bits below).
- Direct-rank eliminates grinding failure (`0` exact) and counter-non-minimality canonicality loss.
- 293 B's reachable-cardinality, 2-byte counter failure, and verification-work trade-offs are exact.
- `tier2` still clears strict $\ge 128$-bit multi-user classical ROM; `tier5` (`n=32, 40`) still strictly clears $\ge 96$-bit concrete QROM (even under an $L_{\max}^2$ sequential O2H modular bound: `118.7–120.3` bits) while remaining below 128-bit strict concrete QROM.

---

## 1. Verified Findings (Confirmed Sound)

All items below were independently checked line-by-line against source code and recomputed at 200-digit `Decimal` / exact integer precision:

1. **All 11 SHA-256 / HMAC-SHA256 layouts & ADRS tags (`security_report.md:56-88`):**
   - Verified directly against `shrincs.py:157-168, 267-368, 383-607, 1627-1684, 1834-1975`: exact input byte lengths (`102`, `118`, `646`, `86+16n`, `246`, `116`, `102`, `>=98`/`96`, `>=107`/`96`, `>=66`/`68`, `>=75`/`73`), exact 12 disjoint ADRS type tags (`{0..6}` stateless vs `{16,17,18,21,22}` stateful at SHA-256 offset 73), exact `ForsTree` `tree_height` separation at bytes `78..81`, exact 5 pairwise-disjoint 48-byte block-0 pads (`0x00^48`, `0x36^48`, `0x5C^48`, `0xC9^48`, `0xA3^48`), exact `SPHX_DIGEST_PREFIX_SIZE = 17 + 5 + 2 = 24 B`, exact `SHRINCS_SL_SIGNATURE_SIZE = 5,777 B`, and exact `H_msg_sl` inner length-68 edge case (`sf_root[:14-len(ctx)]`) at `len(ctx)+len(message)==2`.
   - Verified `direct.py:32-56` literally reuses `H_grind(..., 0)[:16]` (hard-capping $L_{\mathrm{label}} = 128$), enforces `c == 0`, maps `indexes = [r - 1 - x]`, and uniquely pins `leaf_depth == 4` (disabling the 5,777 B stateless fallback) via `len(wire) == 82 + 16*n`.
   - Verified `compact_cached.py:181-187` pins depth and disables stateless fallback; verified cross-profile same-seed chain overlap (`WotsCPrf`/`WotsCHash` omit profile, radices, $S, V$).
2. **Exact combinatorics, 293 B trade-off, and grinding availability (`security_bounds.py:80-265, 828-932`):**
   - Verified exact capacities for all 5 existing profiles (`402 B`: `341306924093215745910409056036014841986`, `L_max=114`; `338 B`: `340414645318999661536974338398391710235`, `L_max=397`; `404 B`: `5182193840560693000439807710448615436`, `L_max=91`; `293 B`: `125892664217542390325166556325003264 ≈ 2^116.59968`, `L_max=1023`; `596 B`: `5181241160064611531897369560287267312 ≈ 2^121.96271`, `L_max=15`).
   - Verified `293 B` losses (`5.36303 b` vs 596 B; `11.40032 b` vs $2^{128}$), 2-byte counter failure (`2.938516e-11 ≈ 2^-34.9861` per sig, lifetime $2^{40}$ union bound `32.31 > 1`), 3-byte counter failure (`6.930705e-2697 ≈ 2^-8956.4471`), expected valid counters (`998.0542`, `6206.9876`, `997.8708`), and exact match of `failure_upper_scaled_int` against `frontier.py:tail`.
   - Verified all 30 revised candidates' `T`, `S`, `V`, `L_max`, strict minimality (`cap(T) >= 2^L` and `cap(T-1) < 2^L`), `pk_bytes`, and wire lengths `1 + n_R + ceil(h/8) + c_B + n_B*(n+h)` at $h=4$ and $h=8$. Notably, `ProfileSpec.wire_bytes` (`security_bounds.py:346-350`) **correctly** grows the signature header as `n_R` grows (`18 B` for T0/T1, `22 B` for T2, `26 B` for T3/T4, `34 B` for T5 at $h \le 8$) while keeping `pk_seed` in the public key (`+0 B` sig).
3. **Grinding vs direct-rank `H_grind` hit probability & SUF-CMA canonicality (`security_report.md:104-123`):**
   - Verified that because `decode` is injective on accepted labels for all 5 profiles, each raw `H_grind` query hits a fixed target word with exact probability $(A / 2^{128}) \cdot (1/A) = 2^{-128}$ (including 293 B), while the abstract codebook-only / modulo-biased probability drops to $1/A \approx 2^{-116.60}$.
   - Verified that counter non-minimality breaks unique-encoding canonicality for all grinding profiles while external attackers without `sk` still face the antichain / DM-TCR barrier (`free R'` + `c'`).
4. **Stateful Classical ROM Theorem 1 (`security_report.md:148-165`):**
   - Verified that for the **stateful-only** branch, the tight direct-ROM chain bound `2(q_h+1)/N_B` (without $L_{\max}$) IS mathematically sound: by chronological first-hit induction on distinct-tweak steps `F_0, ..., F_{L-1}`, conditioned on no prior hit to any unrevealed $x_k$ or chain collision $F_k(y) = x_{k+1}$, each unrevealed $x_k$ remains uniform over unqueried inputs, collapsing the step sum to $\sum_k q_k / N_B \le q_h / N_B$ for guessing plus $\le q_h / N_B$ for collisions.
   - Verified the modular Classical ROM WOTS+ chain factor `(L_max + 1)` (`(L_max - 1)` `DM-UD` hybrids + `1` `DM-PRE` + `1` `DM-SPR`), `U(U-1)/(2 N_seed)`, `C(U,3)/N_seed^2` (`2^-162.585` at $U=2^{32}, n_{\mathrm{seed}}=16$), and `fors_per_query_hit_upper(2^40) = 6.230749e-40 = 2^-130.237718` at 200 digits.
5. **Strict epistemic separation:** Functional tests, combinatorial capacity $A(n,S,V)$, grinding availability, classical ROM, QROM query security, and NIST MAXDEPTH gate budgets are cleanly separated with no security qualification overclaim from finite tests.

---

## 2. Critical Mathematical & Reduction Bugs (MUST FIX)

### [C1] Missing Multiplicative O2H / Amplitude-Squaring Factors in Theorem 2 (Adaptive Multi-User QROM)
- **Locations:** `security_report.md:184, 194-195`; `security_bounds.py:633-702`
- **Bug:**
  - `security_report.md:194` explicitly quotes the one-sided search O2H inequality $\Pr[\mathrm{win}_H] \le \mathbf{2}\Pr[\mathrm{win}_G] + 8(q_h+1)^2 / N_{\mathrm{sk}}$, and line 195 derives the adaptive $R_k$-freshness bound via Cauchy–Schwarz across $Q_{\mathrm{tot}}$ steps.
  - Yet Theorem 2 (`security_report.md:184`) and `security_bounds.py:666-701` sum the post-hop forgery terms (`F`, `T_sf`, `H`, `H_msg_sf`, `H_grind`, `FORS`) with **multiplicative coefficient `1`** and use **`4 Q_tot q_h / N_R`**, effectively rewriting $(\sqrt{P_3} + \Delta_{\mathrm{PRF}} + \Delta_R)^2$ as $P_3 + \Delta_{\mathrm{PRF}}^2 + \Delta_R^2$ and **dropping all cross terms $2\sqrt{P_3}(\Delta_{\mathrm{PRF}} + \Delta_R) + 2\Delta_{\mathrm{PRF}}\Delta_R$**.
- **Exact derivation & corrected formula:**
  - After classical keygen hygiene ($\varepsilon_{\mathrm{kg}} = \varepsilon_{\mathrm{pkseed}} + \varepsilon_{\mathrm{ov}}$), let $P_1 = \Pr[\mathrm{win}_1]$, $P_2$ after replacing `PRF` and `PRF_msg_sf`, and $P_3$ after adaptive $R_k$ compressed-oracle reprogramming.
  - Because `PRF` (`0x00^48`) and `PRF_msg_sf` inner (`0xC9^48`) occupy disjoint SHA-256 block-0 pad namespaces (while `PRF_msg_sf` outer is hidden behind the secret 256-bit inner digest, see `[M1]`), a single combined one-sided search O2H hop yields $|\sqrt{P_1} - \sqrt{P_2}| \le \Delta_{\mathrm{PRF}} = 2 q_h \sqrt{\mu / N_{\mathrm{sk}}}$ (two separate hops yield $4 q_h \sqrt{\mu / N_{\mathrm{sk}}}$).
  - For adaptive $R_k$ freshness across $Q_{\mathrm{tot}}$ distinct leaves, at signing query $k$ the squared amplitude on already-queried $R_k$ is $\delta_k^2 \le \mu d_k / N_R$ with $\sum_{k=1}^{Q_{\mathrm{tot}}} d_k \le q_h$. Reprogramming alters the state by Euclidean norm $\le 2\delta_k$ per step, giving:
    $$|\sqrt{P_2} - \sqrt{P_3}| \le \Delta_R = \sum_{k=1}^{Q_{\mathrm{tot}}} 2\delta_k \le 2\sqrt{\frac{\mu Q_{\mathrm{tot}} q_h}{N_R}}.$$
  - Combining in amplitude form before squaring yields the **exact** bound:
    $$\mathsf{Adv}^{\mathrm{QROM}} \le \varepsilon_{\mathrm{kg}} + \left(\sqrt{P_3(q_h)} + 2 q_h \sqrt{\frac{\mu}{N_{\mathrm{sk}}}} + 2 \sqrt{\frac{\mu Q_{\mathrm{tot}} q_h}{N_R}}\right)^2,$$
    where $P_3(q_h)$ is the Game-3 compressed-oracle forgery bound.
  - Expanding cleanly via Cauchy–Schwarz $(a+b+c)^2 \le 2 a^2 + 4 b^2 + 4 c^2$ (since $\frac{1}{2}+\frac{1}{4}+\frac{1}{4}=1$) gives the valid linearized upper bound:
    $$\mathsf{Adv}^{\mathrm{QROM}} \le \varepsilon_{\mathrm{kg}} + \mathbf{2}\,P_3(q_h) + \frac{16 \mu q_h^2}{N_{\mathrm{sk}}} + \frac{\mathbf{16} \mu Q_{\mathrm{tot}} q_h}{N_R}$$
    (or $3 P_3 + 12\mu q_h^2/N_{\mathrm{sk}} + 12\mu Q_{\mathrm{tot}} q_h/N_R$).
- **Quantitative impact:**
  - At `global_multi_user` ($\mu=2, Q_{\mathrm{tot}}=2^{40}, q_h=2^{40}$, 402 B tight): written `Adv = 4.26e-13` (`41.09` b) vs exact amplitude-squared `7.57e-13` (`40.26` b, **0.83 b overstated**) vs `2*P_3 + 16*...` `7.96e-13` (`40.19` b, **0.90 b overstated**).
  - Effective `lambda_bit_mw` (402 B `global_multi_user` $\mu \le 2$ tight): written `60.60` b vs exact `60.44` b vs `2*P_3` `60.21` b (**0.15–0.39 b overstated**; for modular `2*P_3`, **0.50 b overstated**).

---

### [C2] Unproved Adaptive QROM Chain Bounds in BOTH "Tight" (`16(q_h+1)^2/N_B`) and "Modular" (`8(L_max+1)(q_h+1)^2/N_B`) WOTS+C Reductions
- **Locations:** `security_report.md:184, 186, 196`; `security_bounds.py:644-645`
- **Bug:**
  1. **Tight direct-QROM (`16(q_h+1)^2 / N_B`):** `security_report.md:196` asserts that because each chain step carries a distinct tweak `(pk_seed_u, ADRS)`, *"the marked fraction in any superposition over tweaks never exceeds the single-target density $1/N_B$,"* claiming `16(q_h+1)^2/N_B` with **neither** an $L_{\max}$ factor **nor** a $Q_{\mathrm{tot}}$ term. This is **not valid as written for an adaptive iterated hash chain**:
     - For an un-decoupled chain $x_0 \to \dots \to x_s \to \dots \to x_L$, revealing $x_s$ correlates $(x_0, \dots, x_{s-1})$ with $F_0, \dots, F_{s-1}$ (indeed, §5 row G3 notes $\mathbb{E}[|(F^k)^{-1}(x_k)|] = k + 1$).
     - In a **non-adaptive** game (where $s$ is known before queries), all $k < s$ can be decoupled in one simultaneous O2H hop with zero $L_{\max}$ loss.
     - In an **adaptive** game (where $s_j$ is chosen at signing query $m \in [1, Q_{\mathrm{tot}}]$), decoupling all chain steps at keygen time and programming the revealed suffix $\{(j, k, x_{j,k}) : s_j \le k < L\}$ at signing query $m$ requires an **adaptive compressed-oracle suffix-reprogramming hop** across the $Q_{\mathrm{tot}}$ distinct leaves, adding a fourth amplitude term:
       $$\Delta_{\mathrm{chain}} = 2 \sqrt{\frac{\mu Q_{\mathrm{tot}} q_h}{N_B}}$$
       inside the square (i.e., an $O(\mu Q_{\mathrm{tot}} q_h / N_B)$ term after squaring!). At $q_h = Q_{\mathrm{tot}} = 2^{40}$ (402 B `global_multi_user`, $\mu=2$), adding $\Delta_{\mathrm{chain}}$ raises `Adv` from `4.26e-13` (`41.09` b) to **`1.08e-12` (`39.75` b, 1.34 b overstated)**, and dominates $q_h^2/N_B$ for all $q_h < Q_{\mathrm{tot}}$ and at `MAXDEPTH = 2^40`.
     - Neither HRS16 nor Hülsing–Kudinov (ASIACRYPT 2022) proves a `16(q_h+1)^2/N_B` adaptive WOTS+ QROM bound free of both $L_{\max}$ and $Q_{\mathrm{tot}} q_h / N_B$.
  2. **Modular WOTS+ QROM (`8(L_max+1)(q_h+1)^2 / N_B`):**
     - `security_bounds.py:645` mechanically substitutes `8(q_h+1)^2` for Classical ROM's `(q_h+1)` in `(L_max + 1)(q_h + 1)/N_B`.
     - However, black-box WOTS+ uses $L_{\max}-1$ sequential `DM-UD` hybrids. In QROM, `DM-UD` is a *distinguishing* problem (incurring $L_{\max} q_h / \sqrt{N_B}$). Replacing `DM-UD` with $L_{\max}$ sequential one-sided search O2H hops gives amplitude sum $\sum_{k=0}^{L_{\max}-1} 2 q_h \sqrt{\mu/N_B} = 2 L_{\max} q_h \sqrt{\mu/N_B}$, which **squares to $O(\mu L_{\max}^2 q_h^2 / N_B)$ — QUADRATIC in $L_{\max}$, NOT linear**!
     - Attempting to partition query weights $\sum_k W_k^{(k)} \le q_h$ across sequential hybrids runs into a state-drift Gronwall bound that still breaks down at $L_{\max} q_h \sim \sqrt{N_B}$ (the exact same $L_{\max}^2$ threshold!).
- **Quantitative impact of $L_{\max}^2$ modular QROM (if sequential O2H hybrids are used):**
  - 402 B (`global_multi_user`, $\mu\le 2$, $L_{\max}=114$): `58.55` b $\to$ **`55.62` b** ($-2.93$ b; at $q_h=2^{40}$, `37.09` b $\to$ `31.21` b, **$-5.88$ b**)
  - 338 B ($L_{\max}=397$): `57.67` b $\to$ **`53.85` b** ($-3.82$ b)
  - 293 B ($L_{\max}=1023$): `57.00` b $\to$ **`52.50` b** ($-4.50$ b)
  - T4 `n=32` ($L_{\max}=76$, strict): `91.32` b $\to$ **`88.67` b** ($-2.65$ b)
  - T5 `n=32` ($L_{\max}=320$, strict): `122.32` b $\to$ **`118.66` b** ($-3.66$ b — still comfortably $> 96$ b)
  - T5 `n=40` ($L_{\max}=98$, strict): `123.14` b $\to$ **`120.32` b** ($-2.82$ b)
- **Required fix:** Either (i) explicitly include $\Delta_{\mathrm{chain}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h / N_B}$ in the tight adaptive direct-QROM bound with its adaptive suffix-reprogramming proof, and use the provable $L_{\max}^2$ sequential-O2H modular QROM bound (or prove/cite an explicit compressed-oracle chain-transition lemma justifying linear $L_{\max}$ without Gronwall blowup), or (ii) explicitly label `16(q_h+1)^2/N_B` as a **non-adaptive / heuristic compressed-oracle target** rather than a proved adaptive theorem.

---

### [C3] `evaluate_nist_maxdepth` Omits the Linear `Q_tot * q_h / N_R` Term, Overstating `MAXDEPTH = 2^40` Physical Gate Security by **8.2–10.2 Bits**
- **Locations:** `security_bounds.py:746-820`; `security_report.md:25, 200, 248-255, 265`
- **Bug:**
  - `evaluate_nist_maxdepth` sets `c2 * q_tot * min(q_tot, q_ser) = 1` and **completely omits** Theorem 2's linear term `c1 * q_tot = mult * 4 * Q_tot * q_tot / N_R` (and `c0`).
  - Under Zalka's parallel model ($P$ processors, each of sequential query depth $q_{\mathrm{ser}} = \max(1, D_{\max} / d_{\mathrm{hash}})$, total queries $q_{\mathrm{tot}} = P \cdot q_{\mathrm{ser}}$), the linear term $c_1 \cdot q_{\mathrm{tot}}$ is **NOT** attenuated by depth limits (the combined database size across $P$ processors of depth $q_{\mathrm{ser}}$ is still $q_{\mathrm{tot}}$), so the depth-capped advantage equation is:
    $$\mathsf{Adv}(q_{\mathrm{tot}}, q_{\mathrm{ser}}) \le c_0 + c_1 \cdot q_{\mathrm{tot}} + c_2 \cdot q_{\mathrm{tot}} \cdot \min(q_{\mathrm{tot}}, q_{\mathrm{ser}}) = 1.$$
  - In the depth-bounded regime ($q_{\mathrm{tot}} > q_{\mathrm{ser}}$), the exact breaking query budget is:
    $$q_{\mathrm{break}} = \frac{1 - c_0}{c_1 + c_2 \cdot q_{\mathrm{ser}}} \quad \left(\text{NOT } \frac{1}{c_2 \cdot q_{\mathrm{ser}}}\right)!$$
- **Exact quantitative impact at `MAXDEPTH = 2^40` (`global_multi_user`, $Q_{\mathrm{tot}}=2^{40}, d_{\mathrm{hash}}=2^{12} \implies q_{\mathrm{ser}} = 2^{28} \ll Q_{\mathrm{tot}}$):**
  - Even using Theorem 2's *written* $c_1 = \mu \cdot 4 Q_{\mathrm{tot}}/N_R = 2^{43}/N_R$, $c_1$ exceeds $c_2^{\mathrm{tight}} \cdot q_{\mathrm{ser}} = 112 \cdot 2^{28}/N_R = 2^{34.81}/N_R$ by **$293\times$ (8.20 bits)**!
  - Physical SHA-256 gate security ($\log_2 G$) at `MAXDEPTH = 2^40`:
    | Profile | Written (`security-receipt.json`) | Adding Theorem 2's own `c1` (`4*mu*Q/N_R`) | Corrected `[C1]` `cs2` (`16*mu*Q/N_R`) |
    | :--- | :---: | :---: | :---: |
    | **402 B tight** | `111.19` | **`103.00`** ($-8.20$ b) | **`101.00`** ($-10.20$ b) |
    | **402 B modular** | `107.09` | **`102.92`** ($-4.18$ b) | **`100.98`** ($-6.11$ b) |
    | **338 B modular** | `105.35` | **`102.74`** ($-2.61$ b) | **`100.94`** ($-4.41$ b) |
    | **T2 `n=20` tight** | `143.19` | **`135.00`** ($-8.20$ b) | **`133.00`** ($-10.20$ b) |
    | **T4 `n=24` tight** | `175.19` | **`167.00`** ($-8.20$ b) | **`165.00`** ($-10.20$ b) |
    | **T5 `n=32` tight** | `239.00` | **`230.99`** ($-8.01$ b) | **`229.00`** ($-10.00$ b) |
  - At `MAXDEPTH = 2^64` ($q_{\mathrm{ser}}=2^{52} > Q_{\mathrm{tot}}$) and `2^96` ($q_{\mathrm{ser}}=2^{84}$), $c_2 \cdot q_{\mathrm{ser}}$ dominates $c_1$ (though `[C1]`/`[C2]` still shift $c_2$).

---

### [C4] Stateless Hybrid Branch (`H_msg_sl`) Copies Stateful Disjoint-Leaf `R`-Freshness Bounds Despite Having NO Leaf Tweak, and Omits Multi-User FORS $\max_{u \le U}$ Tail Bound
- **Locations:** `security_bounds.py:508-514, 653-659`; `security_report.md:153, 189`
- **Bug:**
  1. **Missing leaf tweak in `H_msg_sl`:** `H_msg_sf` (`shrincs.py:561`) includes `leaf` (distinct per signing query), which is the *sole* reason prior queries partition across signing queries ($\sum_{u,\ell} q_{u,\ell} \le q_h$), yielding `q_h / N_R` (Classical) and `O(Q_tot * q_h / N_R)` (QROM). By contrast, **`H_msg_sl` (`shrincs.py:533`) contains NO leaf index**: all $Q_{\mathrm{sl}}$ stateless signatures of user $u$ share identical `(pk_seed_u, sl_root_u)`.
     - Under a pre-signing $R$-freshness reprogramming hop, all $Q_{\mathrm{sl}}$ draws for user $u$ collide against the *same* set of prior queries $q_u \le q_h$:
       - **Classical ROM:** `Q_sl_per_user * q_h / N_R` (NOT `q_h / N_R` at `security_bounds.py:512`!). At `global_multi_user_sl_max` ($Q_{\mathrm{sl}} = 2^{40}$), this drops to `q_h / 2^88` (**88 bits**, not 123 bits!).
       - **QROM:** `O(Q_sl_per_user * Q_sl_tot * q_h / N_R)` (NOT `4 * Q_sl_tot * q_h / N_R` at `security_bounds.py:657`!). At `global_multi_user_sl_max`, this is $2^{80} q_h / 2^{128} = q_h / 2^{48}$ (vacuous at $q_h = 2^{48}$!).
     - **Required fix:** Do **not** model `H_msg_sl` via stateful pre-signing $R$-freshness reprogramming. Follow SPHINCS+ / BH+19 / HK22 by proving **ITSR (Interleaved Target Subset Resilience)** directly in the ROM/compressed-oracle (replacing the bogus `q_h / N_R` and `4 Q_sl_tot q_h / N_R` terms with the actual ITSR bound, including the `PRF_msg_sl` randomizer collision / ITSR terms).
  2. **Multi-user FORS $\mathbb{E}[\max_{u \le U} \hat{\varepsilon}_u]$ gap & missing `+1`:**
     - `security_bounds.py:509, 654` plugs single-user expected FORS hit probability $\varepsilon_{\mathrm{FORS},1}(Q_{\mathrm{sl}}) = \mathbb{E}[\hat{\varepsilon}_1]$ into multi-user games ($U = 2^{20}, 2^{32}$). Because FORS indices are public in every signature, an adaptive adversary observes all $U$ users and directs all $q_h$ queries at $u^* = \arg\max_{u \le U} \hat{\varepsilon}_u$, achieving $q_h \cdot \mathbb{E}[\max_{u \le U} \hat{\varepsilon}_u] > q_h \cdot \mathbb{E}[\hat{\varepsilon}_1]$. While for `global_multi_user` ($Q_{\mathrm{sl}}=2^{10}$) the max-over-users spike is tiny ($\sim 2\times$, $\sim 2^{-164} \ll 2^{-128}$) and for `global_multi_user_sl_max` at most one user can spend $Q_{\mathrm{sl,tot}}=2^{40}$, the proof must include a multi-user concentration/tail bound (or bound via the worst-case $r_{\max}$ across all $U$ users).
     - Also, Classical `t_sl_fors = qh_d * eps_fors` (`security_bounds.py:511`) omits the `+1` verifier query (`(q_h + 1) * eps_fors`), inconsistent with QROM line 656 (`(q_h + 1)^2 * eps_fors`).

---

## 3. Moderate Technical, Audit & Modeling Discrepancies (SHOULD FIX)

1. **[M1] `PRF_msg_sf` / `PRF_msg_sl` outer HMAC call lacks `pk_seed_u` (`security_report.md:159`):**
   - Line 159 claims *"every user's `PRF` and `PRF_msg_sf` input contains `pk_seed_u`"*. In `shrincs.py:395, 606`, `pk_seed_u` enters only the **inner** SHA-256 call of `PRF_msg_sf`; the **outer** SHA-256 call is `sha256((sk_prf_u ^ 0x5C^16) || 0xA3^48 || inner(32))` with **no `pk_seed_u`**. Multi-user separation of the outer call relies instead on the hidden 256-bit `inner` digest (`+ Q_tot / (N_sk * 2^256)` classical, negligible at $2^{-344}$). Likewise, hedged `PRF_msg_sl` (`opt_rand != pk_seed`) separates users via `sf_root_u` inside `M_ctx` plus secret `opt_rand`. State this explicitly.
2. **[M2] `restricted.py:22` unsalted multi-user `sk_prf` derivation and pad reuse (`security_report.md:99`):**
   - `restricted.py:22` computes `hmac.digest(sk[16:32], b"HBS08 leaf prf" + bytes([i]), "sha256")[:16]`. Section 1.3 item 6 missed two weaknesses: (i) it uses `key = sk_prf` padded with `0x00^48`, sharing the `PRF_msg_sl` HMAC pad namespace (`0x36^48` / `0x5C^48`, separated only by message length `15 B` vs `>= 34 B`); and (ii) it omits `pk_seed`, `p.commitment`, and `p.structure`, so compromising restricted devices across multiple users exposes an **unsalted multi-target preimage** surface on `sk_prf` (and yields identical leaf keys across profiles if a seed is reused).
3. **[M3] Revised-tier wire depth mismatch (`h=4, 8` vs `global_multi_user` `h=10`), hardcoded `direct.py` offset, and stateful-only `H_msg_sf` length overlap (`security_report.md:283-306`):**
   - Table §7 evaluates security at `global_multi_user` ($Q_s = 2^{10}$, requiring $h \ge 10$ and `idx_bytes = 2`), but reports wire sizes only at $h=4$ (16 leaves) and $h=8$ (256 leaves). At $h=10$, signatures are `2*n_B + 1` bytes larger than the $h=8$ column (e.g., T2 `n=20`: **623 B**, T2 `n=24`: **703 B**, T4 `n=32`: **1,035 B**, T5 `n=40`: **1,635 B**). Add a `Wire h=10 (B)` column or note this explicitly.
   - Note that `direct.py:54-56` hardcodes the 18-byte slice `wire[:18] + bytes(2) + wire[18:]`, which must be parameterized to `1 + n_R + ceil(h/8)` for T2–T5.
   - Note that if a stateful-only deployment of T0–T4 omits `sl_root` from `bound_message` (consistent with `pk_bytes_stateful_only = n_seed + n_B`), `H_msg_sf` inner minimum length (`59, 67, 75, 83, 91` B for T0–T4) falls **below** `H_msg_sf` outer length (`73, 81, 85, 89, 97` B), creating a same-length overlap at specific `len(ctx)+len(msg)` (only T5 stays strictly separated: `107 > 105` B).
4. **[M4] Verifier query count (`V` calls to `F`, `h` calls to `H`) vs `(q_h + 1)` and `lambda_bit_mw` at `q_h = 1` (`security_bounds.py:406-408, 499-502, 562-563`):**
   - If verification queries are counted separately from `q_h`, a 0-query adversary triggers up to `V` (up to `L_max` per forged chain) `F` calls and `h` `H` calls in `shrincs_verify`, not `1`. Conversely, if verification queries are charged to total runtime `T = q_h + 1`, evaluating `q_h / Adv(q_h)` at `q_h = 1` artificially penalizes single-user tight classical ROM by `0.70` bits (`124.30` vs `125.00`).
   - Also explain in §7 why Tier 5's `CL MU mm2` is identically `221.7` across all `n in {16, 20, 24, 32, 40}`: at `q_h = 1`, `lambda_bit_mw` is capped by the constant `5*U/2^256 = 2^-221.68` block-0 pad overlap term (whereas `lambda_break_half` is `246–251` bits).
5. **[M5] NIST MAXDEPTH apples-to-oranges comparison (`security_bounds.py:771-805`):**
   - `evaluate_nist_maxdepth` compares SHRINCS's **reduction upper bound** ($c_2 = 112/2^{128}$, including Zhandry $8\times$, $\mu=2$, and 6-term union bound) against AES-128's **concrete attack cost** ($1/2^{128}$). Because $c_2$ enters linearly in the depth-bounded regime ($D_{\max} \in \{2^{40}, 2^{64}\}$), this shifts SHRINCS down by the full `6.81` bits (pure parallel-Grover attack cost on 16-byte SHA-256 is `2^118.0 / 2^94.0 / 2^82.0` gates vs Jaques20's `2^116.8 / 2^92.8 / 2^82.2`). Showing both the attack-cost floor and the reduction ceiling side by side makes the comparison unambiguous.
6. **[M6] Grinding vs direct-rank amortization phrasing (`security_report.md:119`):**
   - Line 119 states grinding saves `"~3× SHA-256 blocks per trial"`. More accurately, it saves **3× SHA-256 calls** (`H_msg_sf` inner + outer + `H_grind` vs `H_grind` alone) and **4–5× SHA-256 compression blocks** (with cached `pk_seed || 0^48` midstate, `H_grind` takes 1 compression per `c` trial vs `2 + 2 + 1 = 5` blocks for short messages or `1 + 2 + 1 = 4` blocks if mutating only the final block of a long message).
7. **[M7] Slight conservatism in "$n_B \ge 34$ B" claim (`security_report.md:31, 305`):**
   - For the *tight* QROM bound (with `n_md = n_B`), `n_B = 33 B` already yields `129.0` b (`strict`) / `128.5` b (`mu2`) under Theorem 2 as written (and `~128.1` b after fixing `[C1]`). Requiring `n_B >= 34 B` is specifically needed for the *modular* QROM bound (which is `~126.6` b at `n_B = 33 B`, `n = 40`).

---

## 4. Exact Transcription, Arithmetic & Rounding Errors in `security_report.md` (MUST FIX)

Every entry below was cross-checked directly against `security-receipt.json` (SHA-256 `3f0bd3b6...`):

| # | Location | Written in Report / Code | Actual Value in `security-receipt.json` / Exact Math | Error |
| :-: | :--- | :--- | :--- | :--- |
| **T1** | `security_report.md:25` | `"7.7–11.5 bits below"` (modular MAXDEPTH vs Jaques20) | 402 B modular is `9.7 / 9.7 / 5.7` b below (correctly `5.7–9.7` on L265!); 338 B is `11.5 / 11.5 / 6.5` b below $\implies$ **`5.7–11.5` bits** for 402 B/338 B (`4.4–12.8` across all 5 profiles) before fixing `[C3]` | **2.0-bit lower-bound error** |
| **T2** | `security_report.md:213` (Table §5, G4) | `"loses 15 bits (3.05 × 10^-5 vs 2.15 × 10^-9 one-sided search)"` at $q_h=2^{48}, n_{\mathrm{sk}}=16$ | `naive_prf_distinguishing_o2h = 3.051758e-5` ($2^{-15}$); single-PRF `prf_sk_seed_qrom = 1.862645e-9` ($2^{-29}$, **14.0-bit** gap); two-PRF sum = `3.725290e-9` ($2^{-28}$, **13.0-bit** gap vs single-PRF dist. or **14.0-bit** vs two-PRF dist.) | **Wrong number (`2.15e-9`) & wrong bit gap (`15` vs `14`)** |
| **T3** | `security_report.md:241` (Table §6.1, 596 B `single_user_16`) | `CL-ROM ts/ms = 124.30 / 122.48`, `tm2/mm2 = 124.30 / 122.48`, `CL Hybrid mm2 = 121.59` | Receipt: **`124.30 / 122.64`** (`122.64245`), **`124.30 / 122.64`**, **`121.68`** (`121.67807`) | **Off by `-0.16` b and `-0.09` b** (broke exact 1.00-bit diff vs L242) |
| **T4** | `security_report.md:242` (Table §6.1, 596 B `global_multi_user`) | `CL Hybrid mm2 = 120.67` | Receipt: `120.67807` $\to$ **`120.68`** | Rounding error (`-0.01` b) |
| **T5** | `security_report.md:239` (Table §6.1, 293 B `single_user_16`) | `CL Hybrid mm2 = 116.96` | Receipt: `116.96658` $\to$ **`116.97`** | Rounding error (`-0.01` b) |
| **T6** | `security_report.md:240` (Table §6.1, 293 B `global_multi_user`) | `CL Hybrid mm2 = 115.96` | Receipt: `115.96658` $\to$ **`115.97`** | Rounding error (`-0.01` b) |
| **T7** | `security_report.md:285` (Table §7, T0 `n=16`) | `CL MU mm2 = 117.4` | Receipt: `117.34716` $\to$ **`117.3`** | Rounding error (`+0.1` b) |
| **T8** | `security_report.md:30, 293-294` (Exec Summary & Table §7, T4 `n=24, 32`) | `CL MU ms = 182.6` (`n=24`), `184.7` (`n=32`) (`182.6–184.7`) | Receipt: `182.54982` $\to$ **`182.5`**, `184.64685` $\to$ **`184.6`** (`182.5–184.6`) | Rounding error (`+0.1` b) |
| **T9** | `security_bounds.py:251-253` | Comment claims `ROUND_FLOOR` on `-log2` | Uses default context (`ROUND_HALF_EVEN`) and `round(..., 4)` | Comment/code mismatch (negligible numerically) |

---

## 5. Required Fix Checklist for Re-Verification

To reach `SOUND_AS_WRITTEN`:
1. **Fix Theorem 2 & `evaluate_qrom` (`[C1]`, `[C2]`):**
   - Restore the exact amplitude-squared O2H / adaptive-reprogramming inequality $(\sqrt{P_3} + \Delta_{\mathrm{PRF}} + \Delta_R + \Delta_{\mathrm{chain}})^2$ (or its valid Cauchy–Schwarz linearization $2 P_3 + 16\mu q_h^2/N_{\mathrm{sk}} + 16\mu Q_{\mathrm{tot}} q_h/N_R + \dots$) so no O2H factor of 2 or cross term is dropped.
   - Explicitly resolve the adaptive WOTS+C chain bound: include $\Delta_{\mathrm{chain}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h/N_B}$ for the tight adaptive direct-QROM bound, and replace the unproved linear-$L_{\max}$ modular QROM term with the provable sequential-O2H $L_{\max}^2$ term (or supply a complete compressed-oracle chain-transition lemma proving linear $L_{\max}$).
2. **Fix `evaluate_nist_maxdepth` (`[C3]`):**
   - Solve `c0 + c1 * q_tot + c2 * q_tot * min(q_tot, q_ser) = 1` (including `c1` from adaptive `R` / chain reprogramming), updating all `MAXDEPTH = 2^40` gate figures in `security-receipt.json` and `security_report.md`.
3. **Fix stateless hybrid `H_msg_sl` & multi-user FORS modeling (`[C4]`):**
   - Remove the invalid disjoint-leaf `q_h/N_R` (Classical) and `4 Q_sl_tot q_h / N_R` (QROM) terms on the stateless path and replace with an explicit ITSR reduction bound; add `+1` to Classical `t_sl_fors`; document or bound the multi-user $\max_{u \le U}$ FORS tail.
4. **Incorporate moderate audit clarifications (`[M1]`–`[M7]`):**
   - Document `PRF_msg_sf` outer HMAC separation (`inner` digest), `restricted.py:22` unsalted multi-user `sk_prf` derivation, `h=10` wire sizes for Table §7 (and `direct.py` header offset / stateful-only `H_msg_sf` inner length overlap), verifier query count convention, MAXDEPTH attack-cost vs proof-bound juxtaposition, SHA-256 call vs compression-block amortization, and `n_B >= 33 B` (tight) vs `34 B` (modular).
5. **Fix all 9 transcription/rounding errors (`[T1]`–`[T9]`):**
   - Regenerate `security-receipt.json` with `python -B security_bounds.py --write`, re-run `python -B test_security.py`, and mechanically verify every table cell in `security_report.md` directly against the regenerated receipt.


---

## Addendum: Post-Revision Re-Audit

**Final Verdict:** **`SOUND_AFTER_REVISIONS`**

### Verified File SHA-256 Hashes & Live Re-Execution (`PYTHONDONTWRITEBYTECODE=1`)
- `security_bounds.py`: `0b38de82062f4e920b0759668e7184700b3b5d4448274a916d7a43b7550d1752`
- `security-receipt.json`: `8f76736863fad4588a88205c94b05e644b4dd09781499bfa85ef6b85dca9afdc` (1,004,214 B)
- `security_report.md`: `f06700b67da7cccc7327257972cc136247cc3b0fcc03d4616e97598e26b6034c`
- `test_security.py`: `8637b8de1d499ebbbafdd43983ba8d9dc3353e13f9f4de2c848a8cfb49692348`
- `python -B security_bounds.py`: **PASS** (byte-for-byte replay matches `8f767368...`)
- `python -B test_security.py`: **PASS (14/14, 0 skipped, 85.3 s)** — including automated table & narrative receipt-consistency assertions
- Independent 200-digit `Decimal` recomputations confirmed exact match for Theorem 2 squared-amplitude QROM (`402 B` GMU tight `60.4420`, mod `55.6276`), full depth-capped MAXDEPTH (`100.908 / 86.864 / 78.442` tight, `99.998 / 77.255 / 73.628` mod, `118.0 / 94.0 / 82.0` pure SHA-256 attack floor; `beta_tight / (alpha_tight * sqrt(2^28)) = 30.75 > 30`), multi-user FORS convexity & values (`2^-171.00`, `2^-147.00`, `2^-135.00`, `2^-130.2377`), G5 PRF obstacle gap (`3.051758e-5` vs `9.313226e-10` = `15.000` bits), Tier 5 `lambda_break_half` range (`236.83`–`247.27`), XOF thresholds (`33 B` tight, `35 B` modular-$L_{\max}^2$), and all parenthetical `global_multi_user_sl_max` cells in Table 6.1.

### Finding-by-Finding Resolution Audit

| Finding | Status | Verification Summary |
| :-: | :-: | :--- |
| **[C1]** | **RESOLVED** | Theorem 2 (`security_report.md:164-189`) and `security_bounds.py:487-540, 695-908` evaluate the exact squared-amplitude bound $\varepsilon_{\mathrm{kg}} + (\sqrt{P_4(q_h)} + \Delta_{\mathrm{PRF}} + \Delta_R + \Delta_{\mathrm{chain}})^2 = \varepsilon_{\mathrm{kg}} + (\alpha q_h + \beta\sqrt{q_h} + \gamma)^2$ plus valid Cauchy–Schwarz linearization $2P_4 + 6(\Delta_{\mathrm{PRF}}^2 + \Delta_R^2 + \Delta_{\mathrm{chain}}^2)$. Strict convexity of $g(u) = \varepsilon_{\mathrm{kg}}/u^2 + (\alpha u + \beta + \gamma/u)^2$ on $u > 0$ independently verified by second derivative, certifying exact endpoint Micciancio–Walter optimality. |
| **[C2]** | **RESOLVED** | Tight adaptive direct-QROM explicitly includes adaptive chain suffix-reprogramming $\Delta_{\mathrm{chain}}^{\mathrm{tight}} = 2\sqrt{\mu Q_{\mathrm{tot}} q_h / N_B}$ (plus $d_{\mathrm{sl}}=5$ hybrid term); modular WOTS+ QROM uses sequential one-sided O2H $\Delta_{\mathrm{chain}}^{\mathrm{mod}} = 2(L_{\max}-1)q_h\sqrt{\mu/N_B}$ scaling quadratically as $\Theta(\mu L_{\max}^2 q_h^2/N_B)$ (`security_bounds.py:728-739`; `security_report.md:176-186`). |
| **[C3]** | **RESOLVED** | `evaluate_nist_maxdepth` (`security_bounds.py:911-1013`) solves the full depth-capped amplitude equation $\varepsilon_{\mathrm{kg}} + (\alpha\sqrt{q_{\mathrm{tot}}\min(q_{\mathrm{tot}}, q_{\mathrm{ser}})} + \beta\sqrt{q_{\mathrm{tot}}} + \gamma)^2 = 1$ (boundary continuity verified). Unattenuated $\beta\sqrt{q_{\mathrm{tot}}}$ drops 402 B tight `MAXDEPTH=2^40` to `100.908` gates (`100.9`), and short-chain 596 B modular (`102.3`) legitimately beats tight-adaptive (`100.9`). |
| **[C4]** | **RESOLVED** | Stateless hybrid branch (`security_bounds.py:340-361, 588-602, 731-739, 840-848`; `security_report.md:149-153, 173-178`) explicitly restricts the $R$-freshness partition to deterministic `PRF_msg_sl` (`opt_rand = None`, where distinct `(u, M_ctx)` pairs partition inner `H_msg_sl` and fresh 256-bit `inner_k` protects outer `H_msg_sl`), logs hedged repeat-message degradation (`Q_sl*q_h/N_R` = 88 b CL, vacuous in QROM at $q_h=2^{48}$), adds `+1` to classical `t_sl_fors`, adds 256-bit `H_msg_sl` inner collision, and uses provable multi-user FORS expectation upper bound $\min(U, Q_{\mathrm{sl,tot}}/Q_{\mathrm{sl}})\cdot\varepsilon_{\mathrm{FORS},1}(Q_{\mathrm{sl}})$ via analytically and numerically verified convexity of $\varepsilon_{\mathrm{FORS},1}(q)$. |
| **[M1]** | **RESOLVED** | `PRF_msg_sf` outer HMAC hidden-`inner` separation and deterministic-vs-hedged `PRF_msg_sl` separation explicitly documented (`security_report.md:85, 143`) and tracked (`prf_outer_inner_digest_sep`). *(Non-blocking note: strictly, outer HMAC guessing scales with $q_h$, i.e. $q_h Q_{\mathrm{tot}}/(N_{\mathrm{sk}}\cdot 2^{256}) \le 2^{-216}$ classically and $\le 2 q_h\sqrt{\mu Q_{\mathrm{tot}}/(N_{\mathrm{sk}}\cdot 2^{256})} \le 2^{-108}$ in QROM, which is $>100$ bits below every active term and alters zero digits.)* |
| **[M2]** | **RESOLVED** | `restricted.py:22` unsalted multi-user `sk_prf` hazard, `PRF_msg_sl` `0x00^48`-pad sharing, and concrete domain-separated KDF mitigation documented (`security_report.md:97-99, 212`) and verified live in `test_security.py:477-489`. |
| **[M3]** | **RESOLVED** | Table §7 adds explicit `Wire h=10` bytes (`wire_bytes_h10 = wire_bytes_h8 + 2*n_B + 1`, verified across all 30 candidates), `direct.py` header-offset parameterization is documented (`security_report.md:54, 303`), and stateful-only `H_msg_sf` inner/outer length overlap (`59..91 < 73..97` for T0–T4; `107 > 105` for T5) is documented (`security_report.md:90`) and tested (`test_security.py:490-508`). |
| **[M4]** | **RESOLVED** | Verifier query-accounting convention (`V`, `h` vs `+1` and `lambda_bit_mw` vs `lambda_query_slope`) stated at `security_report.md:139`; Tier 5 flat `221.7` (`5U/2^256`) vs `lambda_break_half` (`236.8–247.3`) explained at `security_report.md:298` and recorded in receipt. |
| **[M5]** | **RESOLVED** | `pure_sha256_attack_floor` (`118.0 / 94.0 / 82.0` gates for 16 B) juxtaposed beside Theorem 2 ceilings and Jaques20 / NIST Call references (`security_bounds.py:972, 994-1008`; `security_report.md:25, 196, 249-250, 280-296`). |
| **[M6]** | **RESOLVED** | `security_report.md:117` accurately distinguishes 3× SHA-256 calls and 4–5× SHA-256 compression blocks with cached `pk_seed \|\| 0^48` midstate. |
| **[M7]** | **RESOLVED** | `compute_strict_128b_qrom_threshold` (`security_bounds.py:1280-1330`) certifies exact $n=40$ XOF thresholds: **$n_B \ge 33\text{ B}$** tight-adaptive (`128.84` strict / `128.34` $\mu_2$) and **$n_B \ge 35\text{ B}$** modular-$L_{\max}^2$ (`131.74` strict / `131.24` $\mu_2$; `34 B` gives `127.94` strict), matching `security_report.md:31, 210, 302`. |
| **[T1]–[T9]** | **RESOLVED** | All 9 transcription, rounding, arithmetic, and `ROUND_FLOOR` comment discrepancies fixed (`security_bounds.py:279-284`, `security_report.md:25, 30, 208, 233-236, 282, 290-291`), locked down by mechanical table- and narrative-to-receipt regression tests in `test_security.py:659-822`. |
