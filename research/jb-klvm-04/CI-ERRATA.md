# CI errata

Initial run [47674916625](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47674916625): finite-model job succeeded; Lean rejected the depth-zero halt base case because `decide` retained free type variables, and two arithmetic branches because `omega` treated `n*q` and `q*n` as distinct atoms. Repair: normalize the base case with `simp` and `omega`; provide the explicit multiplication commutativity equality. No theorem statement or finite model changed.
