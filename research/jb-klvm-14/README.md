# JB-KLVM-14: Binohash attestation and policy-relative refinement

Parent: [KLVM-13](https://github.com/patrickdugan/jurassic-bitcoin/tree/91d4799027e809bca7b2bd37ff5dce3ea4213629/research/jb-klvm-13). At inspection of [CI 47744424939](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47744424939), Lean was completed successfully and the evidence job reported a success conclusion with an in-progress status. The new branch is a defensive review and abstract specification check, not a stock-consensus implementation.

## Published claim and evidence scope

Primary source: Robin Linus, [Binohash: Transaction Introspection Without Softforks](https://robinlinus.com/binohash.pdf), inspected December 7, 2026, especially §§1.2–1.3, 5.3–5.4, 6.4, 7, 8.2 and 9. The source was inspected as rendered/searchable PDF text; a page-one image was checked. No immutable digest of the PDF was captured.

The paper's intended property is consistency of the executed transaction with the transaction verified in BitVM. Its two-round security estimate is a work-factor analysis with assumptions about the underlying computation and collision search. The subset-signature interface imports the commitment into BitVM. Section 7 expressly discusses which checks depend on that external verifier. The conclusion reports reduced demonstrations and leaves bridge integration as future work. The paper does not supply a general formal reduction establishing post-quantum, proof-conditioned authorization of a live reserve. This review does not independently validate its work estimates.

[ColliderScript](https://eprint.iacr.org/2024/1802), November 15, 2024 version, §1 and §8: a conditional equivalence interface between large and small Script representations provides a theoretical route to covenants. The authors restrict their construction to Tapscript and estimate resource costs. It is a distinct model with no verified transfer to the legacy-only class here.

The original [JB-FAD05 enforcement classification](https://github.com/patrickdugan/jurassic-bitcoin/blob/1444bd4a73cf028c6d88f6a8a6dd58443e26ee68/docs/JB-FAD05.md#enforcement-classification) places the application policy in the external referee and leaves the full dispute verifier unbuilt. The stock fixture therefore remains outside the intended keyless reserve authorization claim. The [KLVM-02 audit](https://github.com/patrickdugan/jurassic-bitcoin/tree/98512c9e4be524899cb411d1c1eebd88fe265389/research/jb-klvm-02) preserves the distinction between a verified restricted class and the general open problem.

## Specification refinement: policy equivalence suffices

Fix an authenticated current context c. Let X denote semantic transaction/application objects, not serialized transaction bytes. A policy R_c(x) tells whether x is a permitted successor. Let v_c(x) be the *semantic* view that a proposed binding proof can justify. It must represent all policy-relevant fields; admissibility and context are explicit.

For perfect soundness in this specification, a view-only policy test exists with exactly the permitted outcomes if and only if R_c is constant on every reachable fiber of v_c. This is a necessary and sufficient abstract condition, not a claim that a concrete digest is perfectly binding. The maximum sound test on a view class is the predicate that all eligible semantic objects in that class satisfy the policy. Empty fibers are vacuous and cannot give a reachable transaction. Full byte equality is sufficient but may be stronger than necessary for policy preservation. This permits a precise semantic target for a future binding proof without treating omitted fields as harmless by default.

The Lean exactViewPolicyIff and safeViewGreatest results formalize this criterion. The domain X must already encode the declared eligibility restrictions; otherwise the model changes. A computational instantiation needs an independent bound on violating policy equivalence, rather than using the perfect property as an unsupported assumption.

## Conditional application theorem

For every consensus-accepted current transition, the proposed application needs the following premises:

1. The proof is verified for the authenticated current context and its certified semantic successor.
2. Proof soundness implies the application policy for that certified object.
3. The binding predicate preserves the declared policy-relevant view from the certified object to the actual transition, and the policy is invariant on that view.
4. Acceptance under the relevant consensus rules entails these checks on every eligible execution path.

Lean policyRelativeComposition proves the resulting implication from acceptance to policy. authenticatedContextComposition verifies the separate context identity premise. The finite checks test the criterion over every small view/policy pair and the composition over two distinct abstract contexts. These are specification tests, not simulations of Bitcoin or proof verification.

In a computational security game, failure of this implication must be bounded by the union of failures of the relevant premises, with the same declared adversary, resource limits, contexts and eligibility. A cryptographic reduction must actually establish these bounds. Inclusion policies can impose additional filtering, but a theorem about filtered acceptance is not a theorem about stock consensus acceptance; filteringPreservesSoundness captures the valid one-way implication. Availability, recovery, and public constructibility require separate proof.

## Decision

The specific missing obligation is mandatory refinement from **stock-consensus acceptance** to a correctly verified, context-bound application statement. The reviewed Binohash publication and existing FAD05 fixture do not independently establish it for the intended reserve. The external cryptographic guarantees audited in KLVM-13 do not supply this implication. We found no new enforceable binding premise; no new candidate, universal impossibility result, PQ guarantee, or production readiness is claimed.

The next gate is evidence review of a precise new candidate or a class-specific binding theorem. Do not add another generic capacity extension without a genuinely new premise. Keep Spiral's proposed rules and Lightninger separate.

## Reproduction

```sh
cd research/jb-klvm-14
python -m unittest test_policy_refinement -v
python policy_refinement.py
lean PolicyRefinement.lean
```

Six new local Lean declarations and five Python tests. CI replays the KLVM-12 ledger and KLVM-13 incremental math/tests, then verifies this increment. The other earlier jobs remain available through their immutable run receipts. No real cryptography, Bitcoin execution or native fixture rerun.
