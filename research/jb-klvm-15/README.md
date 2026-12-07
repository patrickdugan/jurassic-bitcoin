# JB-KLVM-15 Neon preparation

This is a documentation-only agent handoff, based on [KLVM-14](https://github.com/patrickdugan/jurassic-bitcoin/tree/0a8d4e9b21e045ac56a1a254cbbf52157584336d/research/jb-klvm-14). The two jobs of [CI 47745805243](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47745805243) have completed successfully, as independently checked via GitHub job metadata. No new proofs, native runs or executable changes were made in this preparation.

Read [NEON-PROMPT.md](NEON-PROMPT.md) and [gate-register.json](gate-register.json) first. The original goal remains open. The execution task is to locate and audit a new independently supported premise for the precise policy-relative authorization specification. Do not spend the session on generic information-theoretic extensions.

## Starting references
- [KLVM02](https://github.com/patrickdugan/jurassic-bitcoin/tree/98512c9e4be524899cb411d1c1eebd88fe265389/research/jb-klvm-02): Independent audit, errata, SSI boundary and concrete correspondence obligations
- [KLVM09](https://github.com/patrickdugan/jurassic-bitcoin/tree/6bd5da9ad786258fc6305b8e4434e2a771d06070/research/jb-klvm-09): Pinned Core source accounting; coarse envelope is nondecisive
- [KLVM11](https://github.com/patrickdugan/jurassic-bitcoin/tree/23b236204a30614e8f6d6f5ee4b12789e9c15ced/research/jb-klvm-11): Conditional sequential simulation theorem
- [KLVM12](https://github.com/patrickdugan/jurassic-bitcoin/tree/9f54aae24cdec802925576b40ac027a022b25fd3/research/jb-klvm-12): Original-source evidence and decision gate
- [KLVM13](https://github.com/patrickdugan/jurassic-bitcoin/tree/91d4799027e809bca7b2bd37ff5dce3ea4213629/research/jb-klvm-13): External theorem scope and witness-encryption comparison
- [KLVM14](https://github.com/patrickdugan/jurassic-bitcoin/tree/0a8d4e9b21e045ac56a1a254cbbf52157584336d/research/jb-klvm-14): Policy-relative binding and mandatory acceptance refinement
- [FAD05](https://github.com/patrickdugan/jurassic-bitcoin/blob/1444bd4a73cf028c6d88f6a8a6dd58443e26ee68/docs/JB-FAD05.md): Original stock-consensus fixture and enforcement classification
- [Binohash](https://robinlinus.com/binohash.pdf): Primary paper; capture exact version and digest on review
- [ColliderScript](https://eprint.iacr.org/2024/1802): Conditional Tapscript comparison; do not assume legacy or PQ transfer
- [Praxis](https://github.com/psivesely/praxis-lean/tree/3089dae206d6c94251046508ecd6b31f0268e4cb): Published classical WE formalization; model/encoding/reduction gaps
- [Spiral](https://github.com/patrickdugan/Spiral/tree/c22156ebe1401a40f8e3e1ac1801d1ff4dc6b861/BIPSpace/Keyless-CHECKSIG): Patched consensus reference only

## Minimal baseline replay

```sh
(cd research/jb-klvm-12 && python -m unittest test_decision_audit -v)
(cd research/jb-klvm-13 && python -m unittest test_external_premises -v)
(cd research/jb-klvm-14 && python -m unittest test_policy_refinement -v)
lean research/jb-klvm-13/ExternalPremises.lean
lean research/jb-klvm-14/PolicyRefinement.lean
```

Use the pinned Lean 4.19.0 environment. The KLVM-14 CI is the receipt for the historical incremental replay; it does not verify this document-only preparation or the external cryptographic literature.

## Exit criteria
A candidate-specific assurance result supported by a new concrete premise, or an explicit OPEN_NO_NEW_PREMISE verdict with precise unresolved obligations. Production remains disabled.
