# Finite canonical claim identity experiment

This is design B from README.md. The reserve permits exactly two mutually exclusive presigned successor transactions, using a single P2WSH funding outpoint. Each successor commits to a separately generated Lamport domain and two independent branch pools. At the root, each selected branch requires the exact tuple committed for its domain and one independent PQSB authorization. All branches share one gate suffix. The graph has six independently generated pools in total.

The root commits both successor policies indirectly through the setup's separately signed templates. Transaction binding and deletion of unused openings remain assumptions; the test deliberately retains synthetic setup keys in memory and does not prove their deletion. The two choices are fixed before funding. There is no general dynamic trace verifier or arbitrary proof-conditioned payout.

Tests run with stock Bitcoin Core 31.1, explicit standardness and disabled network connectivity. Two fresh graphs exercise invalid-to-valid and locally-valid-to-locally-valid replacement across an invalidated block. A valid recovery of the first invalid identity is a positive control. The second identity's fixed valid claim cannot be disproved using its own, the orphaned, or mixed-domain openings in the tested scripts. Each choice has a distinct txid and committed successor program; the same funding outpoint supplies mutual exclusion. A mature release is a positive control. Results are pending CI; no success claimed from code alone.

The Lean model proves domain consistency implies absence of a locally invalid mixed opening for a valid domain, under a fixed-domain premise; append preserves the invariant. It explicitly assumes exact successor binding and injective commitments. This is an abstract result, not a reduction from PQSB or SHA256.

Finite presigning enumerates alternatives. For a binary full trace tree of depth d, the straightforward unmerged construction has 2^d leaves and 2^(d+1)-2 edges. Claim identities alone do not make this practical at scale. Before generalizing, distinguish local gate validity from validity of the committed application trace, and preserve the application statement, disputed interval, and successor state identity on every transition. A six-block delay here is a test setting only. Wallet outputs at the terminal boundary are ordinary classical outputs. No production custody enabled.

Run via the branch CI or locally with the same pinned upstream and isolated Core binary:
    python research/jb-pqvm-03/claim_isolation.py /path/to/implementation-app /tmp/isolation.json
    lean research/jb-pqvm-03/ClaimIsolation.lean
