# JB-KLVM-07: verified operational lowering and guarded-path certificates

Parent: [JB-KLVM-06](https://github.com/patrickdugan/jurassic-bitcoin/tree/55ce38c8dbde10a9114672234fc0d5eedf9e269e/research/jb-klvm-06). Both jobs of [CI 47675951084](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47675951084) independently confirmed successful. This work is pure abstract finite-language verification, separate from the Lightninger custody track. It constructs no Bitcoin scripts, transactions, signatures, or cryptographic proofs.

## 1. Why this is a useful intermediate theorem

Previous packages assumed a suitable conjunctive factorization. An operational stack program instead has repeated reads, mutable stack shape, conditional execution and aborts. The missing logical bridge is a verified lowering that preserves acceptance before attempting the separator analysis.

The restricted language uses Boolean stack values and explicit reads of the same immutable environment (proof label, output label, indexed witness slots). It has constants, duplicate/drop/swap, negation, conjunction, guard, branch, halt and abort. It also has a fixed abstract observation table indexed by the output label and one Boolean argument, returning true, false or abort. The table is arbitrary and finite; it is not an ECDSA or Script model. The terminal rule accepts a nonempty stack whose top is true. Empty or insufficient stacks abort. All programs terminate by their finite continuation-tree syntax.

## 2. Exact operational lowering

The symbolic compiler replaces each stack value with a KLVM-06 Expr. Copying a value duplicates the same expression; it cannot choose a different witness value for a repeated read. A branch retains its guard in a conditional expression. A failing guard and stack underflow compile to false.

The three-valued observation is lowered to two total Boolean lookup expressions: whether the result is defined, and its Boolean value (default false only in the aborted case). The definedness condition is conjoined with the continuation. This prevents a later negation or discarded value from hiding an earlier abort.

Lean proves lookupEval and loweringSound by structural induction over the program, for every symbolic initial stack and every environment. The statement is equality of the concrete operational verdict and the compiled expression's evaluation, not just agreement of a chosen test set. The eligibleLoweringSound theorem explicitly conjoins a separately supplied eligibility expression.

## 3. Guarded path expansion

The compiled expression is expanded into a disjunction of conjunctive paths. Conjunction combines path families by a Cartesian product. A branch prefixes its true paths with the guard and its false paths with the negated guard. Other expressions remain atomic. No hidden joint expression is dropped.

guardedPathsSound proves the expansion exactly equivalent to expression evaluation. acceptanceHasGuardedPath combines that theorem with the lowering. separatedPathFactorization invokes the actual imported KLVM-06 dependency theorem when a path is partitioned into two factor lists whose membership is exactly that of the original path, and whose public-input restrictions hold.

If every accepting path has a valid separation using k_i shared Boolean slots, the acceptance relation on the full finite eligible grid has a rectangle cover with at most

    L <= sum_i 2^k_i.

This follows from one rectangle per consistent shared assignment per path. Paths may overlap, and impossible paths can overcount capacity. Profile compression from KLVM-05 and exact partial-domain analysis from KLVM-04 remain applicable. A joint path prevents certifying the complete program via this method; it must not be silently omitted. This sum-of-capacities consequence is a mathematical corollary; the Lean file proves the per-program lowering, guarded expansion and per-path factorization, not the full finite counting corollary.

## 4. Finite audit

The independent CPU evaluator and symbolic compiler are exercised over 1,660 generated programs and all 16 environments on four Boolean variables. The fixture includes all 81 three-valued four-entry observation tables, repeated slot reads, stack underflow, a normal false result versus immediate abort, dropped results, control flow, and explicit eligibility. For every guarded path, the KLVM-06 structural checker either finds a factor placement or marks it joint. For certified paths the direct existential relation equals the union obtained from independently projected local constraints. A program is marked certified only when every path is separated; certified whole-program unions are also compared to exact minimum rectangle-cover counts.

Syntactic dependencies are conservative. The reported number of structurally certified programs measures this compiler/analysis, not the expressive power of the language.

## 5. What remains for keyless BitVM

This is a faithful lowering of the stated Boolean language into the *actual* previous constraint theory, not a correspondence theorem for the prior Nat-valued MiniScript or Bitcoin Core. Actual stack-byte encodings, arbitrary query contexts, script-code selection, multisignature behavior, resource limits, transaction-wide eligibility and cryptographic semantics are outside the proof. The new model does not convert the 201-opcode ceiling into a bound on transcript capacity. Perfect soundness, computational proof binding and public constructibility remain separate questions.

## Reproduce

```sh
cd research/jb-klvm-07
python -m unittest test_operational_lowering -v
python operational_lowering.py
# Build the preserved dependency module outside the repository:
mkdir -p /tmp/klvm07-olean
(cd ../jb-klvm-06 && lean -o /tmp/klvm07-olean/DependencySeparator.olean DependencySeparator.lean)
LEAN_PATH=/tmp/klvm07-olean lean OperationalLowering.lean
```

Six new Lean declarations and seven Python tests, plus all 74 earlier audited declarations and 42 earlier Python tests. Hosted CI uses Lean 4.19.0 and the previous immutable baselines. No real funds or production use.
