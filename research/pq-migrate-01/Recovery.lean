/- Abstract authorization lemmas only. No SHRINCS implementation or full graph proof. -/
namespace PQMigrate01

def available (disabled stateful stateless cached ecc : Bool) : Bool :=
  cached || stateful || stateless || (!disabled && ecc)

theorem independent_fallback (disabled stateful cached ecc : Bool) :
    available disabled stateful true cached ecc = true := by
  cases disabled <;> cases stateful <;> cases cached <;> cases ecc <;> decide

theorem ecc_only_disabled :
    available true false false false true = false := by decide

theorem exhausted_no_fallback :
    available true false false false false = false := by decide

end PQMigrate01
