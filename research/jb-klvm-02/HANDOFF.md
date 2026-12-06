# JB-KLVM-02 execution handoff

Review the precise claims made by JB-KLVM-01 before extending its proposed obstruction. Use this bundle's README, theorem-ledger.json, and preflight checks. Parent is 3929dbf1b936c5cb2fa53fc58c92c0c5c12c8bcb. Keep this work in Jurassic Bitcoin; do not resume the Lightninger/PQSB graph tasks.

## WP1: Evidence and theorem-scope review

Reproduce the immutable baseline, including the 21-theorem Lean axiom report and the finite receipt. Verify the new preflight. For every entry of the ledger, classify whether the conclusion is a definition, conditional theorem, empirical observation, or verified statement about concrete consensus. Report all assumptions. Correct overstatements in a separate errata file; preserve the original bundle.

## WP2: Specify the model correspondence

Define the source language and execution context precisely. Cover legacy, P2SH, SegWit v0, Tapscript, and relevant policy versus consensus flags separately. Use pinned Core source and BIPs 16, 65, 66, 68, 112, 141, 143, 147, 341 and 342 as references, alongside the existing evidence inventory. A fixed-witness forward correspondence and a transformed-witness realizability theorem are separate proof obligations. Account for shared witness variables, byte constraints, failure versus abort, signature reuse, script-code selection, input context and transaction-wide validity. Identify unsupported semantics explicitly. Keep new experiments at the abstract interpreter level; no live spending or cryptographic forgery experiments.

## WP3: Repair the synthetic reference and formal spec

Add proof-to-commitment consistency as a required invariant. Keep proof provenance, output-set soundness, computational authorization and constructibility distinct. Include arbitrary funded states and a clearly defined post-funding selection criterion. Treat digest binding as a computational assumption rather than a proof of unrestricted mathematical injectivity. Add finite regression controls and Lean lemmas whose hypotheses state the actual required correspondence.

## WP4: Audit the conditional impossibility result

Derive only the conclusions that follow from the established representation and realizability hypotheses. Separate finite menus, fixed-point existence, computational search cost, and concrete script-resource bounds. A specific measured verifier footprint does not prove a universal lower bound. For any proposed alternative mathematical mechanism, first specify its authorization relation, scope, assumptions and resource-proof obligations; keep it at the abstract design level unless a later separately reviewed research plan justifies implementation. Do not turn abstract countermodels into exploit code or transaction generation.

## WP5: Deliver

Return a theorem-by-theorem verdict and an evidence-backed boundary for the restricted language, plus open proof obligations for stock consensus. Record whether there is a proved class obstruction, an unresolved case, or a candidate requiring further proof. No universal impossibility or new keyless implementation claim from these preflight tests alone.

CPU-only. Run Python and Lean 4.19.0 tests and CI. Push the completed audit to a clearly named successor branch in patrickdugan/jurassic-bitcoin. Return immutable bundle URI, source commit, CI verdict, receipt hashes, and explicit unresolved assumptions. Preserve the existing test fixtures; use no real funds, wallet material, or public-network actions.
