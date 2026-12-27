import Audit.Verification.Theorems
import Audit.Verification.Returns
/-! Fails the build if a theorem rests on a gap (`sorry`) or on an axiom of our own. -/
open Lean Elab Command in
elab "#only_standard_axioms " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let bad := (← liftCoreM <| collectAxioms n).filter (· ∉ [``propext, ``Classical.choice, ``Quot.sound])
    if bad.isEmpty then logInfo m!"{n}: proved" else throwError "{n} rests on {bad}"

#only_standard_axioms audit.untouched_log_passes audit.cut_log_passes audit.passing_log_was_not_altered
  audit.passing_log_is_true audit.refused_changes_nothing audit.genesis_total audit.recording_returns
