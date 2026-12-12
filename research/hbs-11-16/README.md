# HBS-11–16 qualification gym (preparation)

Parent: `patrickdugan/jurassic-bitcoin@250a2e78b10d0e1ef422cee86a4e818fa6396f43`, draft PR #19. The three hosted jobs at `3cea58e44c2d03468e84de382baa1937969e30b1` passed. The parent report records local direct-encoder and Lean validation. A new workflow explicitly replays the final parent's added direct encoder and archive; its status must be read from Actions.

Run the two dependency-free CPU gates with Python 3.11+ and assertions enabled:

```sh
python -B scd.py
python -B relation.py
```

Both passed locally, including exact receipt replay. `scd.py` constructs symmetric saturated chain partitions of 340 products, checks 11,110 words, 6,190 rank crossings and 2,218 coefficient bounds. Independent integer DP reproduces seven minimum signing-work results, including the 402/338-byte direct encoders' full-domain capacity. These finite checks support the proof development; the general theorem still needs kernel verification.

`relation.py` proposes a new fixed-grant binary ABI for HBS-14, with three consecutive state transitions and 24 rejecting controls. The SHA-256 statement commits the old and new state roots, batch digest, exact scope and actor role. The scope includes key, profile, network, grant, policy, owner, device and committee identities. The oracle has no cryptographic authentication or proof generation. A real split verifier must verify actual authorization and bind the exact same statement; a claimed Boolean approval inside a witness is insufficient. An ordered authoritative root and a valid initial lease must be supplied independently. The fixed grant excludes dynamic enrollment, revocation updates, handover and multi-key batches. Retirement records irreversible consumption; it does not prove worker quiescence or cancel an issued signature. The ABI is a proposed research comparator, separate from the previous JSON batch format. Any change requires a new version and matched independent fixtures.

The campaign is defined in `NEON_GOAL.md`. Start with the final-parent replay, then HBS-11/12 and the dedicated HBS-14 proof. Physical counters, complete security reductions, and stock-consensus PQ settlement are still open. All tests use public synthetic fixtures; never use production signing keys or funds.
