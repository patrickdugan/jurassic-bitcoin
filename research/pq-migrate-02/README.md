# PQ-MIGRATE-02 — pinned weight accounting and executable-spec gate

## Evidence

The earlier PQ-MIGRATE-01 Espresso arm was a synthetic pool, and allowed
replacement from separate abstract slots. The actual SHZ reserve receipt
rejects parent fee replacement once a one-time authorization is exposed.
Use an independent fee child if available, or replay the original bytes.
Never emit a second distinct parent authorization for the same one-time pool.

Pinned SHZ source:
https://github.com/patrickdugan/SatsHedgeZero/blob/25a1a03653c556de95c2f6fd0678b7997768a18d/research/pqsb_02/receipts/regtest-wsl.json
(blob 6cc7af10c8d946ae52ecd1637613d5698355afcd). Archived Core 31.1 regtest, SegWit 64-bit profile,
79 commitments, 9 positions, 4 pins. This is NOT the 80/88-bit profile.
The archive records 100,000 sats funding, 10,000 payout, 87,500 rollover,
2,500 fee, one signer call, seven rejected mutations, parent RBF rejection,
and identical-byte replay after reorg. No fresh Core execution here.

I independently parsed the archived raw transaction and unsigned template
through the GitHub connector. The sanitized fixture carries lengths and
amounts only; no raw transaction, opening, key, or nonce bytes. The original
signed transaction is 4,082 bytes, stripped 168 bytes, weight 4,586 WU,
vsize 1,147. The unsigned template has 125 stripped bytes and two outputs.
The signed transaction adds a third 34-byte zero-value nonce output.

## Reproduce the executed calculation

```sh
node research/pq-migrate-02/weight.cjs > /tmp/pq-migrate-02-weight.json
diff -u research/pq-migrate-02/weight-receipt.json /tmp/pq-migrate-02-weight.json
```

Exact CompactSize framing and weight math, for synthetic native witness
shapes based on BIP360 (https://bitcoin.org/bip/360/). Keep two original
outputs by length, omit grinding nonce, same one-input stripped size.
One 48-byte SHRINCS pubkey push and placeholder opcode => 50-byte leaf;
P-521 assumes a 67-byte compressed pubkey, one-byte push, one-byte opcode,
and a 132-byte fixed-width signature; a hybrid has both script fragments.
There are no assigned opcodes, real sighashes, annexes, added sighash flags,
or actual native output semantics. Depth 1 is a two-leaf minimum; depths 3
and 8 are sensitivity cases. 660 bytes is the illustrative depth-8 stateful
signature (548 + 7*16). Tree depth here means spend-script Merkle depth;
stateful signature depth is independent. No comparison of security levels
is implied. The P-521-only arm is disabled by hypothesis after tripwire.

| Hypothetical native authorization (depth 1) | Weight | vB |
| --- | ---: | ---: |
| p521_only | 740 | 185 |
| shrincs_stateful_min | 1139 | 285 |
| shrincs_stateful_depth_8 | 1251 | 313 |
| shrincs_stateless | 6368 | 1592 |
| hybrid_stateful_min | 1341 | 336 |
| hybrid_stateless | 6570 | 1643 |

Archived Espresso: 1,147 vB, including nonce output. 12 policy checks
pass; this tiny policy truth table is not an actual CPFP or mempool test.

## Reference benchmark gate (prepared; not run here)

Upstream public executable specification:
https://github.com/SHRINCS/shrincs-bip/tree/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8
The Python reference is deliberately slow and omits durable state management.
Do not treat its timing as optimized signing throughput.

```sh
git clone https://github.com/SHRINCS/shrincs-bip /tmp/shrincs-pinned
git -C /tmp/shrincs-pinned checkout --detach f6ec72bce4835a4b881a759c464c34c1aeb6d7a8
python3 research/pq-migrate-02/bench_shrincs.py --upstream /tmp/shrincs-pinned --out /tmp/shrincs-receipt.json --keys 1
```

The runner uses two distinct stateful counters in a depth-one balanced
tree, an exhausted counter, and an explicit stateless fallback. It checks
lengths, message/outcome/fee, context, signature, and key mutation rejection
and records keygen/sign/verify time. It signs a synthetic contract digest,
not Bitcoin's proposed transaction sighash. It uses public deterministic
test seeds solely for reproducibility, exports no secret keys, and does
not broadcast. Run with Python 3.11+.

Local environment could not resolve github.com; no actual reference
benchmark, P-521 implementation benchmark, Lean or Core execution yet.
Native contract paths still require agreed leaf rules and a protocol that
enforces exact payouts when an ECC branch disappears; a signature alone
does not enforce these payouts. Follow up with real signed synthetic
templates, independent signer and state-loss tests, and a pinned Core
regtest run for supported Espresso outputs. Keep P2MR on a synthetic verifier.
