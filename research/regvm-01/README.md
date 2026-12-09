# REGVM-01: keyless settlement through RegScript digest reconstruction

The candidate RegScript rules enforce the selected payout in this experiment.
A 313-byte program accepts an oracle opening for Alice or Carol, calculates
the payout from the authenticated reserve value, and compares the reconstructed
transaction digest with the host's `SIGHASH DEFAULT`.

The native C interpreter and Python reference agree on all 58 recorded
executions. Twelve valid settlement cases pass. Forty-two rejection cases
cover the settlement and recipient hashlocks. Four additional successes check
recipient redemption and deliberately weakened contract controls.

Research branch: `research/regvm-01-20261209`.
Parent: `f9514778c06dbbf51660067cc4f05dda561d2ec6`, the EspressoVM-07 branch.
Pinned RegScript: `ed47cbc31d41388149563d86713e9a997f738e2d`.
The repository and pinned upstream trees contained no AGENTS.md at the start
of this tranche. The user's repository instructions govern the work.

## What is executed

The reserve uses a P2MR tree containing the settlement program and an
always-failing sibling leaf. Each outcome has its own SHA256 commitment.
The witness supplies the selected outcome and its 32-byte opening. The
program verifies that opening and selects the corresponding embedded P2MR
recipient root. The two allowed recipients are chosen before funding;
the outcome is selected when the reserve is spent.

The payout is the actual reserve amount minus a fixed 1,000-sat fee. A
strict inequality requires a positive remainder. Each recipient output is
spendable under its own hashlock, which the suite also executes. Every
opening and outpoint in this bundle is a deterministic public fixture.

The contract carries no elliptic-curve key and executes no signature check.
Production use would still require an oracle policy that releases the
appropriate opening. The fixture establishes the connection between a
chosen permitted branch and the actual transaction output. A computation
proof verifier and an optimistic dispute lifecycle remain separate work.

### Baseline size and work

Both outcomes produce the same resource counts.

| Quantity | Measured value |
| --- | ---: |
| Reserve | 100,000 sats |
| Payout | 99,000 sats |
| Program | 313 bytes |
| Witness stream | 144 bytes |
| Depth-one control block | 33 bytes |
| Complete serialized input witness | 496 bytes |
| Stripped transaction | 94 bytes |
| Transaction weight including marker and flag | 874 WU |
| Transaction virtual size | 219 vB |
| Executed instructions | 34 |
| Charged work | 130 |
| Available work | 1,067 |
| Remaining work | 937 |
| VM hash calls / compression blocks | 7 / 11 |

The work allowance is `571 + serialized witness bytes` under the pinned
draft. Hash profiling counts are the VM's counters; they exclude hashes
inside the transaction-host callbacks. These are candidate-rule resource
measurements. The experiment makes no node relay-policy measurement.

## How the output is bound

The stream starts with a 111-byte input opening:

| Opening field | Bytes |
| --- | ---: |
| Current outpoint in wire order | 36 |
| Spent amount, LE64 | 8 |
| Length-prefixed P2MR scriptPubKey | 35 |
| Executing TapLeaf hash | 32 |

An exact one-byte selector and the 32-byte oracle opening follow it.
The assembly accepts selector `00` for Alice and `01` for Carol. Comparing
the selector with each exact byte produces the canonical boolean used
by `IF`.

Once the oracle check succeeds, the program constructs one serialized
output from the computed amount and selected recipient root. It hashes
that output, then reconstructs the DEFAULT transaction digest using the
supplied input opening. The reconstruction fixes version 2, locktime zero,
sequence `fffffffd`, input index zero, one input, one output, no annex,
the executing leaf, key version zero and signature site `ffffffff`.

`SIGHASH r14 DEFAULT` obtains the digest from the transaction host.
`VERIFY_EQUAL r14 r13` requires the two digests to agree. The argument
for binding passes through the outer transaction hash and the inner
input/output-vector hashes. Its cryptographic assumptions are explicit
in [FORMAL-SCOPE.md](FORMAL-SCOPE.md).

The independent host in `strict_host.py` parses the actual stripped
transaction and derives every digest aggregate from its fields. Spent
output records stand in for a validating node's UTXO lookup. The witness
cannot supply replacement host aggregates through this interface.
The host authenticates the exact program/control path against the spent
P2MR root before execution.

## Executed checks

| Check group | Result |
| --- | --- |
| Native C / Python fixture agreement | 58/58 expected outcomes |
| Valid settlement cases | 12/12 accepted |
| Intended rejection cases | 42/42 rejected |
| Recipient redemption | 2/2 accepted |
| Weakened-program controls | 2/2 accepted as expected |
| Forced host callback failures | 3/3 rejected, zero published counters |
| Host digest comparisons during replay | 808 matching comparisons |
| Independent host test methods | 10/10 passed |
| Independent host digest matrix | 240 matches plus 12 paired SINGLE rejections |
| Local Lean declarations | 10/10 checked under Lean 4.19.0 |
| Upstream conformance | 270 tests, 2 skipped; 688 accepted / 317 rejected C/reference executions |

The upstream skipped tests require the optional WCT offline tree builder.
They exercise signature-tree generation outside this hash-only settlement
fixture. `make -C interpreter check` also passed the workspace tests.
The upstream universal Lean development uses Lean 4.33.1; this tranche
checks its own standalone binding lemmas with 4.19.0.

### Mutation coverage

Recipient substitutions fail even when the substituted recipient belongs
to the other permitted branch. The suite changes payout values, splits a
payout across outputs and adds zero-value outputs. It also changes actual
transaction fields and spent-output metadata while keeping the original
witness, and then tests an updated amount opening with the wrong fee.

Other cases exercise a second input, selected input index one, an annex,
forged input-opening fields, both cross-branch oracle substitutions,
malformed selectors and incomplete or excess stream data. Control-path
mutations include a changed sibling, a wrong header, malformed length and
depth 129. Valid paths at depths 0, 1, 2 and 128 are exercised. Amount
cases include zero, the exact fee, signed-number encoding boundaries,
the minimum positive payout and MAX_MONEY.

A different funded program with its final digest comparison removed
accepts an outside-policy recipient. A separately authenticated SUCCESS
marker also accepts. The original settlement rejects that same marker
when it is substituted without changing the funding commitment. These
controls demonstrate that authorization depends on the exact committed
program and its digest comparison. The settlement and recipient programs
are scanned for SUCCESS markers before the replay.

The C host is separately forced to fail authentication, SIGHASH and the
hash callback. Each failure aborts verification and leaves zero result
counters.

## Formal result

`output_change_yields_hash_collision` gives the central reduction:
under the explicit serialization assumptions, an altered output vector
with the same final digest supplies a collision in the outer hash or
in the hash of serialized outputs.

Further lemmas derive the single-input restriction from the authenticated
amount vector, the selected singleton payout and exact conservation after
the 1,000-sat fee. Selector decoding and separation between distinct
oracle commitments have their own declarations.

These proofs treat serialization and SHA256 as parameters. Each positive
binding result supplies pair-specific collision-exclusion assumptions.
The emitted bytecode and C host are connected to the model through the
recorded executable checks. A formal refinement of that connection is
still required for an end-to-end application theorem. Six declarations
use no axioms; three use `propext`; the arithmetic settlement declaration
uses `propext` and `Quot.sound`.

The previous `JB-PQVM04.keylessGrindingSymmetry` theorem assumes equal
work across outputs in its `digestUniform` field. Its scope is the
specified public grinding model. RegScript's digest comparison changes
the verification relation used by this experiment.

## Consensus and application scope

The VM applies provisional RegScript leaf `e8` and P2MR control header
`e9`. Upstream assumes BIP 360 together with the proposed depth-zero
execution change in bitcoin/bips PR 2388. Deployment requires activation
of the applicable rules. No Bitcoin Core block-admission result or
public-chain transaction is part of this evidence.

This program chooses between two destinations already committed by the
reserve. A wider settlement relation must check the computation that
authorizes its output choice. Oracle authenticity, disclosure behavior
and liveness also require an application design.

The single-input restriction excludes cross-input authorization delegation.
A batching design would need to authenticate the relevant input vectors
and enforce group value conservation and per-input conditions. The
hypothetical CTV/APO digest modes, direct transaction accessors and P2MR
path opcodes discussed upstream are outside this program; it uses the
assigned draft instructions available at the pinned commit.

## Reproduce

Requirements: Python 3.10+, Node.js supporting ES modules, a C11 compiler,
GNU Make and Lean 4.19.0. The native VM uses Python hashlib callbacks for
cryptography in this replay. Curve backends are unused.

```sh
git clone https://github.com/JeremyRubin/regscript.git /tmp/regscript-regvm01
git -C /tmp/regscript-regvm01 checkout ed47cbc31d41388149563d86713e9a997f738e2d
python3 -B research/regvm-01/package.py --check
make -C /tmp/regscript-regvm01/interpreter check
python3 -B research/regvm-01/test_strict_host.py /tmp/regscript-regvm01
python3 -B research/regvm-01/replay.py /tmp/regscript-regvm01 --check
lean research/regvm-01/Binding.lean
```

The replay rejects a changed upstream commit, tree or tracked source file.
It rebuilds the assembly and fixtures, runs the C/Python comparisons,
and requires byte-identical committed receipts. `UPSTREAM.json` records
the pinned source hashes. `MANIFEST.sha256` covers the research sources,
receipts and workflow. `package.py --check` also reconstructs the archive
and checks its exact bytes against `BUNDLE.sha256`.

`regvm-01-replay.zip` contains the source and evidence paths relative to
the repository root, including the workflow and manifest. External
RegScript and Lean dependencies are pinned separately. The archive uses
fixed metadata and stored ZIP entries for deterministic bytes.

## Source references

- [Pinned RegScript draft](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/register-script.md)
- [Upstream digest-reconstruction examples](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/web/wasm/introspection_samples.py)
- [Native host contract](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/interpreter/register_script.h)
- [C/Python differential runner](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/interpreter/conformance.py)
- [Upstream Lean theorem and trust boundary](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/posts/proving-the-regscript-verifier.md)
- [Scoped authorization delegation](https://github.com/JeremyRubin/regscript/blob/ed47cbc31d41388149563d86713e9a997f738e2d/scoped-authorization-delegation.md)
- [Prior keyless symmetry experiment](https://github.com/patrickdugan/jurassic-bitcoin/tree/f9514778c06dbbf51660067cc4f05dda561d2ec6/research/jb-pqvm-04)
