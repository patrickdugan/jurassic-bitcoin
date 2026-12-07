# Neon xHigh execution brief: JB-KLVM-15

## Mission
Work in patrickdugan/jurassic-bitcoin on research/jb-klvm-15, based on KLVM-14 at 0a8d4e9b21e045ac56a1a254cbbf52157584336d. This is the original Jurassic Bitcoin stock-consensus keyless authorization track. Keep Spiral as a functional reference for proposed rules, and do not switch to Lightninger, PQSB custody graphs, or presigned-output optimization.

Determine whether there is a genuinely new, independently supportable theorem or published mechanism whose security specification resolves any of KLVM-14's missing premises for proof-conditioned successor authorization. The decisive question is mandatory refinement from actual acceptance to the authenticated proof-certified application relation. Prefer one candidate-specific result over another general mathematical framework. This is a defensive security review and specification-verification task, not a deployment or spend-construction task.

## Work sequence
1. Freeze the existing baseline, inspect the source register, read KLVM-02's errata and KLVM-14's theorem statements, and verify the current checkout against the pinned references. Replay the most relevant existing Lean 4.19.0 and Python tests. Verify the historical CI job status independently. Do not report old successes as new execution.
2. Read the primary Binohash paper at its exact retrievable version. Record its content hash and page/section references, theorem hypotheses, security game, stated guarantee, scope, and assumptions. Separate transaction-attestation binding from application authorization. Check the applicability of the theorem to the actual current-context relation, including its quantifiers, any external validation assumption, and classical versus quantum claim. Do not infer a concrete cryptographic reduction from toy models.
3. Conduct a targeted primary-source literature review for a genuinely new, relevant binding theorem or published assurance result. Review ColliderScript/ColliderVM, PIPEs and Praxis as comparative evidence only; be precise about their validation rules, scope, setup and classical/PQ distinction. Avoid repeating KLVM-13 as a general survey. Pin sources and classify what is proved, conditional, estimated, measured or unknown.
4. If there is a new supported premise, produce a formal, candidate-specific assurance specification and proof of the implications that follow from that premise. Use KLVM-14's policyRelativeComposition, exactViewPolicyIff and authenticatedContextComposition; distinguish assumed predicates from independently established facts. A new theorem is valuable only if it addresses a previously open gate. Otherwise record the exact blocker and close the decision gate with OPEN_NO_NEW_PREMISE. Do not create a generic KLVM-16 plan merely because the task is unfinished.
5. Audit resources and liveness separately. Cite the relevant pinned validation rules; no universal opcode or information bound may be inferred from the coarse KLVM-09 estimate. Do not equate filtered miner inclusion with consensus enforcement. Do not call theoretical parameter estimates production security.

## Acceptance and safety scope
Use CPU-only source review, mathematical models, formal proof checking, and existing non-operational regression tests. No transaction construction or signing, cryptographic search, live-network experiments, access to real funds, production change, or implementation of methods to circumvent authorization. Review the candidate's security and correctness rather than generating a bypass. Keep all historical baselines untouched. Do not run expensive GPU or cloud jobs. A documented unresolved result is a valid completion.

## Deliverables
Under research/jb-klvm-15/:
- REPORT.md: concrete claim, exact premises, evidence, remaining gap, and final decision.
- gate-verdicts.json: every gate from gate-register.json classified with exact source or theorem reference; use VERIFIED_RESTRICTED, CONDITIONAL, OUTSIDE_SCOPE, REFUTED_FOR_FIXTURE, or OPEN. Never promote an assumed premise to verified.
- sources.json: exact URLs, versions, commit/blob or SHA-256 hashes, page/line references and evidence scope.
- If warranted, a small Lean 4.19.0 proof and finite regression tests with independent checks and scope-labeled receipts. No sorry or unreported axioms; include #print axioms output. Explain any unavoidable proof/model limitation.
- ci-verdict.json: actual local commands and results, CI run IDs, job verdicts, and failure/retry receipts. Distinguish reviewed historical runs from new ones.

Use a dedicated worktree, preserve the parent, and push to research/jb-klvm-15. Add a scoped CI workflow if there is new executable work. Give the final immutable tree URI, source commit, exact CI status, and remaining assumptions. Stop after the evidence-supported decision; a missing premise is not a reason to manufacture a construction.
