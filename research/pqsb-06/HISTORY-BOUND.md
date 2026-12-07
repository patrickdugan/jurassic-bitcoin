# PQSB-06D: history-aware exceptional signature bound

Status: Python numerical model executed; Lean source drafted, kernel check pending. No live Core or cryptographic-size signing runs.

Pinned source: EspressoSystems/PQSB d021ad902931f606430276268941856df11f1415, implementation-app/qsb2/predicate.py, p2wsh_pins.py, p2wsh.py and docs/security.md. The exact rational formulas reproduce the upstream per-trial estimates.

## Conditional derivation

Fix a cumulative disclosure history H. O contains the distinct available openings, T contains the exposed tags and tags derivable from O. Define F(H) as all complete ordered h-opening assignments satisfying the deterministic pin-selection model, with distinct commitment identities. P_i(H) counts distinct length-i prefixes of F(H); A=P_h and m=|O|.

Given a fully accepted witness, either all h distance predicates are ordinary or there is a first exceptional signature at position i. The first case is covered by A ordinary events; the latter is covered by P_i prefix events. Assume (1) actual accepted witnesses correspond to F(H) except for separately accounted hash/preimage/interpreter failures, (2) a fixed complete ordinary assignment has fresh-query probability at most product(p_j), and (3) for every fixed eligible prefix the joint event of ordinary predicates at preceding positions and an exceptional signature at i has probability at most Delta_i * product(p_j for j<i), **conditional on H**. Then the union bound gives

alpha(H) <= min(1, A(H)*product(p_j) + sum_i P_i(H)*Delta_i*product_{j<i}(p_j)).

This is a classical fixed-history bound. The fresh-query hypotheses need independent cryptographic proofs, especially for adaptive histories and shared or alternate sighash digests. The exceptional probability in assumption (3) must be justified at the joint prefix-event level; it does not follow merely from an unconditional per-gate Delta. The model assumes uniform residues mod q, as in upstream arithmetic; exact SHA256-to-residue distributions require a separate correction. No QROM theorem or consensus proof is claimed.

The looser P_i <= (m)_i yields the original upstream exceptional term at m=h. Prefixes are monotone with disclosure. Pin constraints can tighten the exceptional term; the ordinary term uses the full arrangement count. The recursive counter is exact in the stated selection model: an opening prefix fixes the removed identities and its tag choices, and the unpinned suffix counts as a falling factorial. Exhaustive toy enumeration tests the vector of all extendible prefix counts, including repeated witness pairs.

## CPU receipt

Run: python3 research/pqsb-06/history_bound.py > receipt.json

Seed 20261207; 12,656 toy prefix-vector cross-checks; 32 synthetic witness pairs per geometry, both witnesses individually satisfy upstream cutoffs. Sampling is uniform rejection over ordered tuples, not actual signer output. Exact rational arithmetic until log2 reporting. First run wall time 2.547s. No GPU or QPU.

| Profile | upstream bits | median two-disclosure bits | min observed bits | max observed bits |
|---:|---:|---:|---:|---:|
|64|64.093109|46.065988|44.199786|49.906376|
|72|72.093109|54.065988|52.199786|57.906376|
|80|80.093109|62.065988|60.199786|65.906376|
|87|87.000000|71.440962|68.727530|77.401947|
|88|88.093109|70.065988|68.199786|73.906376|
|95|94.999973|79.440962|76.727530|85.401947|

Delta exponents for D=55..59: 113.679869,106.000836,98.097602,90.197079,82.303901. Maximum exceptional fraction of the two-disclosure bound across all profiles and samples was 1.229089e-8. These are modeled lower bounds on the negative log2 of the per-query success probability, under the assumptions above; observed minima are not certified worst-case bounds.

## Formal scaffold and next gate

HistoryBound.lean is an unverified draft of finite event covering and union-bound lemmas over a list of equiprobable sample points. It deliberately assumes event-specific cardinality bounds. It does not formalize the pin interpreter or derive Delta. Run Lean 4.19.0 (no external packages), audit axioms, and link the generic lemma to a verified prefix-event cover, actual pin-selection equivalence and conditional exceptional-event bounds. Then add a monotone disclosure ledger to the PQ-DLC lifecycle, with fail-closed rejection of distinct same-pool signatures after publication. Test restart, reorg, fee-only CPFP, and domain isolation on isolated regtest. No mainnet funds.
