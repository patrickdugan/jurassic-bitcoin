# CI errata

Initial [run 47678298815](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47678298815): finite-model job passed, with 1,660 fixture programs, 26,560 environment comparisons, 190,544 guarded-path checks, and zero mismatches. Lean rejected three unsolved simplification goals in the duplicate, drop, and swap underflow cases (`eval w (Expr.lit false) = false`). Added `eval` to those simplifier lists. No compiler definition, theorem statement, or test changed.
