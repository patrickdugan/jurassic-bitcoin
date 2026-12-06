# JB-KLVM-03: authorization information lower bounds

Parent: [JB-KLVM-02](https://github.com/patrickdugan/jurassic-bitcoin/tree/98512c9e4be524899cb411d1c1eebd88fe265389/research/jb-klvm-02). Its [CI run](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47672639309) was independently checked green. Preserve that restricted-language audit. This work is pure finite mathematics and abstract formalization; no new native consensus construction, signing, cryptographic search, or production use.

## 1. A precise conditional factorization

Fix an authenticated old state and a compatible transaction context. Let P be proof identities, O eligible output descriptions, R ⊆ P×O the proof-specific authorization relation. In particular, proof-specific soundness concerns which output a particular proof certifies, even if some other proof also certifies that output.

Assume a verifier has the factorized interface

    Accept(p,o) iff ∃ z∈Z: V(p,z) ∧ B(o,z).

The shared object z may include transcript, branch state, public claims, or certificate material. Every accepting z defines a rectangle L_z×R_z. Perfect completeness and soundness mean their union equals R on the eligible grid. This is the standard nondeterministic rectangle-cover model of communication complexity. It is a hypothesis about the verifier. An arbitrary joint predicate can always be encoded with a sufficiently large shared object; this alone supplies no useful size bound.

For an interactive deterministic protocol, a fixed full transcript yields local consistency constraints: each message is a function of its sender's local input and earlier transcript, and the accepting terminal condition must also factor. The Lean localTraceFactorization lemma handles a list of such local constraints. To transfer this to non-SSI Bitcoin scripts one must supply a verified encoding of the actual program, witness realizability, eligibility, and a justified bound on all shared transcript data. In particular, a count of Boolean signature-oracle responses alone does not bound the entire shared object. If transaction-wide eligibility excludes crossed pairs, the rectangle argument needs an explicitly compatible grid or a revised partial-domain relation.

## 2. Perfect soundness: fooling set and exact cover number

A fooling set is a family of K authorized pairs (p_i,o_i) for which at least one of (p_i,o_j), (p_j,o_i) is forbidden whenever i≠j. Completeness chooses a successful transcript z_i for each pair. If z_i=z_j, crossing the local predicates accepts both crossed pairs. Thus the chosen transcripts are distinct and |Z|≥K. The finite cardinality corollary is elementary; Lean checks the distinctness/injectivity implication.

For the exact diagonal relation, the lower bound is tight using one abstract transcript label per pair. With a fixed-width b-bit shared transcript, b≥ceil(log2 K). Variable-length transcripts require an explicit encoding/counting convention; termination and length may themselves carry information.

A stronger exact characterization holds for every finite relation on a full grid. Form a conflict graph with one vertex per authorized cell. Join two vertices if at least one crossed cell is forbidden. Every sound rectangle is an independent set. A cover assigns one containing rectangle to every vertex, yielding a proper coloring. Conversely, project each color class onto its proof and output coordinates. Compatibility guarantees that the product of those projections is a sound rectangle, and these rectangles cover every authorized cell. Hence the minimum rectangle-cover number equals the chromatic number. Maximum fooling-set size is the clique number and can be strictly smaller. This is a finite combinatorial characterization, not a statement about cryptographic or consensus complexity.

A concrete abstract relation illustrating the strict gap:

    0 1 1 1
    1 0 1 1
    1 1 1 0
    1 1 0 0

Minimum cover/chromatic number = 4, maximum fooling set = 3. The code computes these exactly by union dynamic programming, independent coloring search, and clique search. It also exhaustively compares all 530 Boolean relations for square sizes 1, 2, 3.

## 3. Sharp average-error bound with limited transcript cardinality

Restrict to a diagonal target with K labels. Suppose exactly C of K diagonal pairs are accepted, and there are at most L possible transcripts. Choose one successful transcript for each covered diagonal. Let n_z be the number assigned to label z, including zero for unused labels. Then sum n_z=C. Each group forces n_z(n_z-1) ordered off-diagonal accepted pairs. Pairs within different assigned groups are disjoint. Consequently the total number E of off-diagonal accepts obeys

    E ≥ Σ_z n_z(n_z-1).

This remains valid when rectangles overlap and a diagonal has several possible certificates. The minimum over group sizes is attained by sizes differing by at most one: moving one member from a group of size b+1 to size a, when a<b, preserves C and strictly lowers the sum of squares. The Lean balanceStep lemma checks the exchange inequality. With C=qL+r, 0≤r<L, the exact bound is

    E_min(C,L) = L q(q-1) + 2 r q.

It is tight: partition only the C covered labels into balanced disjoint groups, use one rectangle per group, and accept no other cells. With zero transcript values, only C=0 is feasible. If C=K and L≥K, the bound is zero.

For K≥2, the uniform ordered off-diagonal error rate is at least E_min(C,L)/(K(K-1)). At perfect completeness, C=K. Cauchy-Schwarz also yields the simpler inequality E ≥ K²/L-K for L>0, and an error tolerance ε implies L ≥ K/(1+ε(K-1)). The exact integer bound is sharper when K is not divisible by L. If only the C covered labels are used as the error population, the denominator instead is C(C-1); state the distribution explicitly.

If a common random seed is sampled independently of a *fixed* proof/output pair, and every seed gives a perfectly complete factorized verifier using ≤L transcripts, the same lower bound holds for mean off-diagonal acceptance, and at least one fixed pair has acceptance probability at least that mean. A uniformly permuted balanced partition achieves the bound equally on each fixed distinct pair. This says nothing about a participant who chooses a pair after seeing a public seed, or about the computational cost of realizing accepted witnesses. No computational security conclusion follows from this average-case calculation.

## 4. Implications and limits

These results give an information requirement for an abstract shared verifier interface. They do not prove that existing Bitcoin Script has too little information capacity. A single checked hash commitment can carry a large label; data bits do not map one-to-one to opcodes. To obtain an opcode lower bound, derive both a concrete factorization and an upper bound on the count of distinguishable, consistently realizable shared transcripts from the permitted operations, input encodings, and resource limits. Neither is established here.

Cryptographic binding changes the security game: accepted cross pairs may exist mathematically while efficient participants cannot realize them. Finite rectangle counting gives an exact perfect-soundness bound and a distributional error bound, not a reduction to collision resistance, ECDSA security, or a statement about public-chain funds. A future computational version must define adversary capabilities, proof provenance, transcript generation, eligible public choices, and error over fixed versus adaptive inputs. Avoid treating an existential transcript as efficiently constructible.

For Spiral's TXCOMMIT comparison, the prior state-linked model supplies the intended abstract binding operation under proposed consensus semantics. The model here gives a way to state its information role, without reimplementing that operation or claiming a stock-consensus equivalent. For stock Script, shared/non-SSI witness semantics and representation correspondence from JB-KLVM-02 remain open.

## 5. Verification

```sh
cd research/jb-klvm-03
python -m unittest test_rectangle_audit -v
python rectangle_audit.py
lean RectangleInformation.lean
```

The exact small-universe audit enumerates all 66,066 Boolean acceptance matrices for square sizes 1–4, checks every completeness/rectangle-budget combination, and audits small balanced partitions independently. The finite tests compare 530 general relations against independent graph coloring and clique search; the 4×4 gap example is checked separately. CI replays the 40 preserved Lean declarations and 16 earlier Python tests, and checks eight new abstract Lean lemmas and seven Python tests. The full cardinality and sharp count statements are proved by the mathematical arguments above; Lean checks the central local implications, not a formal library theorem about finite cardinalities or the full global minimization proof.

No universal impossibility theorem, new stock-consensus candidate, computational security bound, or opcode lower bound is claimed.
