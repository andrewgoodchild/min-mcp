import Gate.Extraction
import Common
/-! # What is proved about the gate that every tool call goes through

`see`, `clear` and `permit` are the functions in `src/gate_core.rs`, translated from the
Rust that min-mcp runs. A `Permit` can only be made by them, which the Rust compiler
checks: its field is private. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error

namespace gate

/-! ## 1. Definitions -/

variable {T : Type}

/-- What was found out about a call along the way. -/
structure Facts where
  /-- The scope rules grant the tool to the caller. -/
  granted : Bool
  /-- What the authorizer said. -/
  verdict : Verdict
  /-- The upstream says that the tool only reads. -/
  readOnly : Bool
  /-- It is a write that is held until its outcome is known. -/
  held : Bool
  /-- It is in the audit log. -/
  logged : Bool

/-- The call to `tool` goes through all three steps, and ends with `p`. -/
def Passes (s : Settings) (tool : T) (f : Facts) (p : Permit T) : Prop :=
  ∃ v c, see s tool f.granted = ok (some v) ∧ clear s v f.verdict = ok (some c) ∧
    permit s c f.readOnly f.held f.logged = ok (some p)

/-- What each setting lets by. -/
def Allowed (s : Settings) (f : Facts) : Prop :=
  (f.granted = true ∨ s.scopes_report_only = true) ∧
  (match f.verdict with
    | .Allow => True
    | .NotAsked => s.no_authorizer = true
    | .Deny => s.authorizer_report_only = true
    | .NoAnswer => s.fail_open = true ∨ s.authorizer_report_only = true) ∧
  (s.hold_writes = true → f.readOnly = true ∨ f.held = true) ∧
  (s.log_before_send = true → f.logged = true)

/-- Everything on, and nothing only reported. -/
structure Strict (s : Settings) : Prop where
  scopes : s.scopes_report_only = false
  authorizer : s.no_authorizer = false
  enforced : s.authorizer_report_only = false
  closed : s.fail_open = false
  writes : s.hold_writes = true
  log : s.log_before_send = true

/-! ## 2. Steps on the way -/

theorem see_iff (s : Settings) (tool : T) (g : Bool) (v : Visible T) :
    see s tool g = ok (some v) ↔ (g = true ∨ s.scopes_report_only = true) ∧ v.tool = tool := by
  obtain ⟨a, b, c, d, e, h⟩ := s
  obtain ⟨t⟩ := v
  cases g <;> cases a <;> simp [see, eq_comm]

theorem clear_iff (s : Settings) (v : Visible T) (a : Verdict) (c : Cleared T) :
    clear s v a = ok (some c) ↔ (match a with
      | .Allow => True
      | .NotAsked => s.no_authorizer = true
      | .Deny => s.authorizer_report_only = true
      | .NoAnswer => s.fail_open = true ∨ s.authorizer_report_only = true) ∧ c.tool = v.tool := by
  obtain ⟨s1, s2, s3, s4, s5, s6⟩ := s
  obtain ⟨t⟩ := c
  cases a <;> cases s2 <;> cases s3 <;> cases s4 <;> simp [clear, eq_comm]

theorem permit_step (s : Settings) (c : Cleared T) (r h l : Bool) (p : Permit T) :
    permit s c r h l = ok (some p) ↔ ((s.hold_writes = true → r = true ∨ h = true) ∧
      (s.log_before_send = true → l = true)) ∧ p.tool = c.tool := by
  obtain ⟨s1, s2, s3, s4, s5, s6⟩ := s
  obtain ⟨t⟩ := p
  cases s5 <;> cases s6 <;> cases r <;> cases h <;> cases l <;> simp [permit, eq_comm]

theorem passes_iff (s : Settings) (tool : T) (f : Facts) (p : Permit T) :
    Passes s tool f p ↔ Allowed s f ∧ p.tool = tool := by
  simp only [Passes, see_iff, clear_iff, permit_step, Allowed]
  constructor
  · rintro ⟨v, c, ⟨h1, e1⟩, ⟨h2, e2⟩, ⟨h3, h4⟩, e3⟩
    exact ⟨⟨h1, h2, h3, h4⟩, by rw [e3, e2, e1]⟩
  · rintro ⟨⟨h1, h2, h3, h4⟩, e⟩
    exact ⟨⟨tool⟩, ⟨tool⟩, ⟨h1, rfl⟩, ⟨h2, rfl⟩, ⟨h3, h4⟩, e⟩

/-! ## 3. The theorems -/

/-- **A call gets a permit exactly when the settings allow it.** -/
theorem permit_iff (s : Settings) (tool : T) (f : Facts) : (∃ p, Passes s tool f p) ↔ Allowed s f :=
  ⟨fun ⟨p, h⟩ => ((passes_iff s tool f p).1 h).1, fun h => ⟨⟨tool⟩, (passes_iff s tool f _).2 ⟨h, rfl⟩⟩⟩

/-- **No call without a yes.** With everything on, whatever gets a permit was granted by
the scope rules, allowed by the authorizer, and logged; and a write is being held. -/
theorem no_call_without_a_yes {s : Settings} (h : Strict s) {tool : T} {f : Facts} {p : Permit T}
    (hp : Passes s tool f p) :
    f.granted = true ∧ f.verdict = .Allow ∧ f.logged = true ∧ (f.readOnly = false → f.held = true) := by
  obtain ⟨h1, h2, h3, h4⟩ := (permit_iff s tool f).1 ⟨p, hp⟩
  refine ⟨?_, ?_, h4 h.log, ?_⟩
  · rcases h1 with h1 | h1
    · exact h1
    · rw [h.scopes] at h1; cases h1
  · cases hv : f.verdict <;> rw [hv] at h2 <;> simp_all [h.authorizer, h.enforced, h.closed]
  · intro hr
    rcases h3 h.writes with h3 | h3
    · rw [hr] at h3; cases h3
    · exact h3

/-- **Report-only never refuses**: neither the scopes nor the authorizer stop a call then. -/
theorem report_only_never_refuses {s : Settings} (h1 : s.scopes_report_only = true)
    (h2 : s.authorizer_report_only = true) (h3 : s.hold_writes = false) (h4 : s.log_before_send = false)
    (tool : T) (f : Facts) (hv : f.verdict = .NotAsked → s.no_authorizer = true) : ∃ p, Passes s tool f p := by
  refine (permit_iff s tool f).2 ⟨Or.inr h1, ?_, by simp [h3], by simp [h4]⟩
  cases hv' : f.verdict <;> simp_all

/-- **What is sent is what was checked**: the permit is for the tool that went in. -/
theorem the_same_tool {s : Settings} {tool : T} {f : Facts} {p : Permit T} (h : Passes s tool f p) :
    Permit.impl.tool p = ok tool := by
  unfold Permit.impl.tool
  rw [((passes_iff s tool f p).1 h).2]

end gate
