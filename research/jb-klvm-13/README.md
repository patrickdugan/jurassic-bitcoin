# JB-KLVM-13: external cryptographic premises and authorization scope

Parent [JB-KLVM-12](https://github.com/patrickdugan/jurassic-bitcoin/tree/9f54aae24cdec802925576b40ac027a022b25fd3/research/jb-klvm-12), both jobs in [47743369742](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47743369742) independently checked successful. This is the Jurassic Bitcoin stock-consensus research lane. No Lightninger work, signer, transaction generation, native spend experiment, or production custody change.

## Why reopen the literature gate

A recent paper, [Praxis: Practical Witness Encryption for NP](https://arxiv.org/abs/2611.28552), published November 21, 2026, has an independently inspectable [Lean development](https://github.com/psivesely/praxis-lean/tree/3089dae206d6c94251046508ecd6b31f0268e4cb). This is a concrete example of the kind of distributional premise missing from KLVM-12, for a different cryptographic protocol and security game. It does not establish that premise for Binohash.

## External construction crosswalk

- [Binohash](https://robinlinus.com/binohash.pdf), abstract, sections 1.2–1.3 and conclusion: the paper's primary use is to authenticate a transaction to BitVM. It reports a two-round collision-resistance analysis and four-byte on-chain demonstrations. These are distinct from JB-PQVM-04's single-round public-pool negative control. A general claim that the published two-round construction has equal honest/adversarial work is unsupported. Likewise, attesting a transaction for later verification is a different property from independently enforcing the verified output at the reserve spend. The published security argument and full proof-specific authorization composition still need distinct review, including quantum assumptions.
- [ColliderScript](https://eprint.iacr.org/2024/1802), abstract and section 1: conditional theoretical big/small Script equivalence bridge using hash collisions and Tapscript Schnorr signatures. This is an important counterpoint to the earlier claim that legacy FindAndDelete is the only possible stock-consensus transaction-binding surface. The paper excludes pre-Tapscript for its construction. Its estimated honest work is roughly 2^86 hashes, with 2^56 bytes of space and additional precomputation; the authors state the Script footprint is estimated rather than measured for a complete implementation. Do not label this a validated bare-legacy or PQ candidate. Stock Taproot's key path remains a DLP-hardness dependency, independently of the script path (see [BIP347](https://bips.dev/347/)).
- [ColliderVM](https://eprint.iacr.org/2025/591) removes the need for fraud proofs in its proposed stateful computation protocol while retaining signer and operator honesty assumptions and presigned flows. It is not a deletion-free dynamic-output solution. No claims about current deployment or complete verifier resource measurements follow from this review.
- [Bitcoin PIPEs v2](https://eprint.iacr.org/2026/186), section 1.1 and Definition 1.1: witness-encryption-based binary NP authorization releases an ordinary signing credential. The authors explicitly distinguish that property from persistent message-binding covenants. Their [Feb 23 developer mailing-list description](https://www.mail-archive.com/bitcoindev%40googlegroups.com/msg01352.html) also describes distributed setup with an honesty assumption. Do not conflate removal of an online signer with absence of a setup assumption or with per-message output enforcement.
- Praxis instantiates general NP witness encryption through a Groth16 verifier on BN254 with an honest setup. At its stated 100-bit parameter target the paper estimates 7.88 GiB ciphertext, 2^34.2 field multiplications for encryption and mean 2^33.0 for decryption with a proof. These are author estimates, not local timings. The proof is in bilinear generic-group and random-oracle models with Module-SIS reduction terms, and the concrete pairing-group layer is classical. The September [Hair–Sahai](https://arxiv.org/abs/2609.18275v3) and November [Jutla](https://eprint.iacr.org/2026/2995) generic-group results are likewise classical models, not PQ witness-encryption implementations.

## The precise connection to KLVM-11

At the pinned Praxis repository, `Praxis/Proofs/Coupling/Stopped.lean` proves `couple_stopped`: for each output bit, the two message experiments assign equal probability to that bit together with the event that the designated target query has not occurred. It is equality of restricted **subprobabilities**, not a statement of full-transcript TV zero. Given equality of outside-event masses for both bits, the total masses inside the event are equal by normalization. A Boolean test's overall difference is then bounded by that residual probability. Our six simple Lean lemmas and finite controls verify this elementary interface in integer-mass terms. No part of the upstream cryptographic reduction is replaced by this arithmetic.

In `Praxis/Main.lean` the correctness statement is for an in-shape relation and valid witness. The extraction statement is for an adversary satisfying InClass and retains both MSIS reduction success terms. Read the upstream README assumptions and gaps: the Groth16 verifier encoding and knowledge soundness are not checked, group hardness is not established in Lean, the reduction runtime is outside the formal guarantee, the reductions differ in details from the paper, and the correctness and extraction encryption representations lack an explicit equivalence lemma. The formalization uses Lean/Mathlib 4.33.1 and reports standard Lean axioms and comparator checking. We inspected the exact source; did not build or independently kernel-replay Praxis. The source ledger checks Git blob identities and anchors, not proof validity.

## Output-bound authorization contract

For a fixed eligible output space, let C be a released credential, U(C) the outputs independently authorized by the verifier using C, and R(p) the outputs permitted by the proof-certified statement p. Soundness requires U(C) to be contained in R(p) for every credential that can be released for p. If U(C) is the whole eligible space, release can correctly represent binary entitlement (empty or full allowed set), but cannot enforce narrower proof-specific output policy without another independent binding restriction. This remains true even with ideal witness encryption. If the same resource remains live and released authority persists, its support must also satisfy the policy at later uses; consumption and other genuine revocation mechanisms are outside that persistent-resource model.

This formalizes a composition boundary, not a finding of a defect in PIPEs (which already limits its scope). A useful candidate would need both a verified application statement and an independently enforced binding predicate tying that certified successor to the actual spend. For a computational binding predicate, replace ideal equality by a precise binding assumption and reduction; a proof of a different digest, or mere release of an unrestricted secret, is insufficient. All tests use abstract labels only.

## Next decision gate

Resume the Binohash track on a precise published binding theorem and its actual proof-to-current-output composition obligations. Use ColliderScript as an external example of the missing equivalence interface, while keeping its Tapscript dependence, resource estimates and quantum limitations explicit. Use the Praxis stopped-coupling development as a reference for auditing concrete security games and their model correspondence. A future witness-encryption candidate must separately establish a PQ instantiation and message-scoped authorization. Neither a new stock-consensus candidate nor a universal impossibility is established here.

## Reproduce

```sh
cd research/jb-klvm-13
python -m unittest test_external_premises -v
python external_premises.py --verify-sources
lean ExternalPremises.lean
```

Five Python tests, six local Lean declarations, four pinned upstream text files. The earlier 112-declaration and 82-test baseline was green; the new workflow checks only this increment, leaving the historical baseline immutable. External literature review relied on the public abstracts and relevant accessible sections; no full independent cryptographic audit or native experiments.
