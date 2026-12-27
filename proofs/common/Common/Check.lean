import Lean
/-! `#only_standard_axioms` fails the build if a theorem rests on a gap (`sorry`) or
on an axiom of our own. -/
open Lean Elab Command in
elab "#only_standard_axioms " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let bad := (← liftCoreM <| collectAxioms n).filter (· ∉ [``propext, ``Classical.choice, ``Quot.sound])
    if bad.isEmpty then logInfo m!"{n}: proved" else throwError "{n} rests on {bad}"
