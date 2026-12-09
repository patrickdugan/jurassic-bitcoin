# REGVM-01 formal scope

`Binding.lean` checks the argument that comparing a reconstructed DEFAULT
digest with the host's digest binds the payout to the selected branch. Its
settlement model spends one input, pays one output and deducts 1,000 sats.
The recipient comes from the Alice or Carol branch already embedded in
the policy. A positive-remainder guard supplies the arithmetic bound.

## What the proof establishes

The model has structured transaction inputs and outputs. `messageFor`
forms the commitment fields used by DEFAULT with `ext_flag = 1`, including
the hashes of the input amounts and complete output vector. It also records
the version, locktime, other input-vector commitments, input index, annex
status, executing leaf and signature site. The message encoder includes
the TapSighash tag prefix and fixed zero bytes for the epoch, DEFAULT flag
and key version.

`accepted_outputs_equal` passes through two hash checks. Equality of the
outer digests yields equality of the structured messages under the stated
outer assumptions. Their `outputsHash` fields then agree, which binds the
serialized output vectors under the inner assumptions.

The following reduction states the failure case directly:

> If the reconstructed and actual transactions have different output
> vectors while their final digests agree, then either the outer SHA256
> inputs collide or the two serialized output vectors collide under
> SHA256, provided the two encoders distinguish the corresponding
> structured values.

The reduction is `output_change_yields_hash_collision`. It assumes
pair-specific separation of the encodings and derives a hash collision.
The separate output-binding corollary additionally assumes that those
particular hash inputs avoid collisions. A finite hash function has no
global injectivity assumption anywhere in this file.

`accepted_amounts_equal` applies the same argument to `sha_amounts`.
Its result identifies the complete input-amount vector. Reconstructing a
singleton vector therefore forces the actual transaction to contain one
input. `multiple_inputs_rejected` gives the corresponding rejection result.
This covers the model's protection against two inputs counting the same
successor payout.

`accepted_settlement` combines those facts. It establishes a single
actual input, the expected singleton payout vector and a positive payout.
The actual output sum plus the fixed fee equals the actual input sum.
`changed_outputs_rejected` applies to changed recipients, values, output
order or extra outputs whenever the structured output vector differs.

The selector and oracle lemmas have narrower roles. A successful selector
decode yields exactly the one-byte value `00` or `01`.
`same_opening_cannot_select_distinct_commitments` proves that one opening
cannot satisfy both branches when their committed hash values differ.
Branch truth and which opening the oracle chooses to disclose remain
external policy obligations.

## Assumptions and connection to execution

| Boundary | Status |
| --- | --- |
| Canonical Bitcoin serialization | Encoders are parameters. Each use supplies an explicit separation premise for the two candidate structured values. The file does not implement their byte encodings. |
| Hash binding | The positive binding theorems take explicit pair-specific collision-exclusion premises. The tampering reduction identifies the required collision. Cryptographic work factors remain outside the theorem. |
| Host transaction context | The actual structured transaction is assumed to describe the host's transaction and spent-output metadata. The interpreter's authentication and SIGHASH callbacks require separate validation. |
| VM arithmetic and bytes | The model uses natural numbers. Runtime tests check the emitted program's parsing, scalar limits, exact one-byte selector and hash operations. A compiler or instruction-refinement proof would connect them formally. |
| Selected payout | `accepted_settlement` takes the expected output vector built from the selected policy branch. Oracle-opening checks and selector decoding have separate lemmas; full acceptance of the emitted program remains outside this theorem. |
| P2MR and consensus | The proof assumes the intended executing program and leaf context. P2MR path authentication, activation and Bitcoin Core integration lie outside this file. |

This is a conditional proof about digest reconstruction. Its bridge to the
emitted program consists of the experiment's executable C/Python checks;
a proof of that bridge remains open. The upstream universal verifier proof
has its own host and toolchain assumptions and is independent of this file.

The older `JB-PQVM04.keylessGrindingSymmetry` theorem obtains equal work
from the `digestUniform` field of its model. That theorem concerns the
specified public grinding game. RegScript's digest comparison supplies a
different verification relation for this experiment.

## Kernel check

Run from the repository root with Lean 4.19.0:

```sh
lean research/regvm-01/Binding.lean
```

All ten printed declarations passed locally. Six depend on no axioms;
`accepted_single_input`, `decoded_selector_exact` and
`multiple_inputs_rejected` depend on `propext`.
`accepted_settlement` depends on `propext` and `Quot.sound`, including its
natural-number arithmetic proof. The file introduces no custom axioms and
contains no incomplete proof terms.

## Pinned references

- [RegScript transaction signature contract](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/register-script.md#transaction-signatures)
- [Upstream digest reconstruction example](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/web/wasm/introspection_samples.py)
- [Host callback responsibilities](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/interpreter/README.md#embedding-the-vm)
- [Prior symmetry model](https://github.com/patrickdugan/jurassic-bitcoin/blob/f9514778c06dbbf51660067cc4f05dda561d2ec6/research/jb-pqvm-04/KeylessSymmetry.lean)
