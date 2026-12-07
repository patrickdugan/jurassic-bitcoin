# CI errata

Initial [run 47740334991](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47740334991): finite-model and pinned-source job passed, including 729 law pairs, 1,458 transition checks, 11,664 terminal-test checks, 125 common-simulator triples and zero mismatches. Lean checked eight of nine new declarations. The sole failure was the `rfl` tactic in the empty-list branch of expansionWeightedOverlap, where the goal reduced to a reflexive Nat inequality. Replaced it with `Nat.zero_le 0`. No theorem statement, probability model or finite fixture changed.
