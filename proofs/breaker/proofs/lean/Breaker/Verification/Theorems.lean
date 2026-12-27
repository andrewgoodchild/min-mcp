import Breaker.Extraction
import Common
/-! # What is proved about min-mcp's circuit breaker

`Breaker.new`, `Breaker.check`, `Breaker.result` and `Breaker.abandon_probe` are the
functions in `src/breaker_core.rs`, translated from the Rust that min-mcp runs. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace breaker

/-- How long a probe that hasn't reported back still counts. -/
def lost : Nat := 180000

theorem lost_eq : PROBE_LOST_AFTER.val = lost := by simp [PROBE_LOST_AFTER, lost]

/-- When it is open until, if a call fails at `now`. -/
def reopened (now cooldown : Nat) : Nat := min (now + cooldown) U64.max

theorem max64 : core.num.U64.MAX.val = U64.max := by
  simp only [core.num.U64.MAX, U64.rMax, U64.max]; simp [U64.numBits, UScalarTy.numBits]

/-- All that `check` can do to an open breaker. -/
theorem check_open (b : Breaker) {u : U64} (h : b.open_until = some u) (now : U64) :
    ∃ d b', Breaker.check b now = ok (d, b') ∧
      ((d = .Probe ∧ b' = { b with probe := some now } ∧ u.val ≤ now.val ∧
          ∀ t, b.probe = some t → t.val + lost ≤ now.val) ∨
       (d = .Block ∧ b' = b ∧ (now.val < u.val ∨ ∃ t, b.probe = some t ∧ now.val < t.val + lost))) := by
  unfold Breaker.check
  rw [h]
  by_cases h1 : now.val < u.val
  · exact ⟨_, _, ite_eq_left (by simpa [UScalar.lt_equiv] using h1), Or.inr ⟨rfl, rfl, Or.inl h1⟩⟩
  simp only
  rw [ite_eq_right (by simpa [UScalar.lt_equiv] using h1)]
  cases hp : b.probe with
  | none => exact ⟨_, _, rfl, Or.inl ⟨rfl, rfl, by omega, by simp⟩⟩
  | some t =>
    simp only
    by_cases h2 : now.val < t.val
    · exact ⟨_, _, ite_eq_left (by simpa [UScalar.lt_equiv] using h2), Or.inr ⟨rfl, rfl, Or.inr ⟨t, rfl, by omega⟩⟩⟩
    rw [ite_eq_right (by simpa [UScalar.lt_equiv] using h2)]
    obtain ⟨i, hi, hiv⟩ := u64_sub_total (a := now) (b := t) (by omega)
    rw [hi]; simp only [Std.bind_ok]
    by_cases h3 : i.val < PROBE_LOST_AFTER.val
    · refine ⟨_, _, ite_eq_left (by simpa [UScalar.lt_equiv] using h3), Or.inr ⟨rfl, rfl, Or.inr ⟨t, rfl, ?_⟩⟩⟩
      rw [lost_eq] at h3; omega
    · refine ⟨_, _, ite_eq_right (by simpa [UScalar.lt_equiv] using h3), Or.inl ⟨rfl, rfl, by omega, ?_⟩⟩
      intro t' ht'
      rw [lost_eq] at h3
      cases ht'; omega

/-- All that a failure can do. -/
theorem result_failed (b : Breaker) (most : U32) (cooldown now : U64) (probe : Bool) :
    ∃ b', Breaker.result b most cooldown true probe now = ok b' ∧
      b'.failures.val = min (b.failures.val + 1) U32.max ∧
      b'.probe = (if probe then none else b.probe) ∧
      (if probe = true ∨ most.val ≤ b'.failures.val then
        ∃ u : U64, b'.open_until = some u ∧ u.val = reopened now.val cooldown.val else b'.open_until = b.open_until) := by
  have hmax : core.num.U32.MAX.val = U32.max := by
    simp only [core.num.U32.MAX, U32.rMax, U32.max]; simp [U32.numBits, UScalarTy.numBits]
  have hf := b.failures.hBounds
  obtain ⟨i, hi, hiv⟩ : ∃ i, (if b.failures < core.num.U32.MAX then b.failures + 1#u32 else ok b.failures) = ok i ∧
      i.val = min (b.failures.val + 1) U32.max := by
    by_cases h : b.failures.val < U32.max
    · rw [ite_eq_left (by rw [UScalar.lt_equiv, hmax]; exact h)]
      have := UScalar.add_equiv b.failures 1#u32
      cases hx : b.failures + 1#u32 with
      | ret r => rw [hx] at this; exact ⟨r, rfl, by have := this.2.1; simp at this; omega⟩
      | vis e k => rw [hx] at this; cases e; simp [UScalar.inBounds] at this; scalar_tac
      | div => rw [hx] at this; simp at this
    · refine ⟨_, ite_eq_right (by rw [UScalar.lt_equiv, hmax]; exact h), ?_⟩
      have : b.failures.val ≤ U32.max := by scalar_tac
      omega
  obtain ⟨room, hr, hrv⟩ := u64_sub_total (a := core.num.U64.MAX) (b := now) (by rw [max64]; scalar_tac)
  rw [max64] at hrv
  have hnow : now.val ≤ U64.max := by scalar_tac
  obtain ⟨u, hu, huv⟩ : ∃ u : U64, (∀ s : Breaker, (do
        let i1 ← core.num.U64.MAX - now
        if cooldown > i1 then ok { s with failures := i, open_until := some core.num.U64.MAX }
        else do
          let «until» ← now + cooldown
          ok { s with failures := i, open_until := some «until» }) = ok { s with failures := i, open_until := some u }) ∧
      u.val = reopened now.val cooldown.val := by
    by_cases h : room.val < cooldown.val
    · refine ⟨core.num.U64.MAX, fun s => ?_, by rw [max64]; unfold reopened; omega⟩
      rw [hr]; simp only [Std.bind_ok]
      exact ite_eq_left (by simpa [UScalar.lt_equiv] using h)
    · obtain ⟨u, hu, huv⟩ := u64_add_total (a := now) (b := cooldown) (by omega)
      refine ⟨u, fun s => ?_, by rw [huv]; unfold reopened; omega⟩
      rw [hr]; simp only [Std.bind_ok]
      rw [ite_eq_right (by simpa [UScalar.lt_equiv] using h), hu]; simp only [Std.bind_ok]
  unfold Breaker.result
  cases probe with
  | true =>
    simp only [ite_true, Std.bind_ok, hi]
    refine ⟨_, hu { b with probe := none }, hiv, rfl, ?_⟩
    rw [ite_eq_left (Or.inl trivial)]; exact ⟨u, rfl, huv⟩
  | false =>
    simp only [ite_true, Bool.false_eq_true, ite_false, Std.bind_ok, hi]
    by_cases h : most.val ≤ i.val
    · rw [ite_eq_left (by simpa [UScalar.le_equiv] using h)]
      refine ⟨_, hu b, hiv, rfl, ?_⟩
      rw [ite_eq_left (Or.inr h)]; exact ⟨u, rfl, huv⟩
    · rw [ite_eq_right (by simpa [UScalar.le_equiv] using h)]
      refine ⟨_, rfl, hiv, rfl, ?_⟩
      rw [ite_eq_right (by simpa using h)]

/-! ## The theorems -/

/-- **While it is open, nothing goes out**, and asking changes nothing. -/
theorem open_lets_nothing_out {b : Breaker} {u now : U64} (h : b.open_until = some u) (hn : now.val < u.val) :
    Breaker.check b now = ok (.Block, b) := by
  obtain ⟨d, b', hc, h1 | h1⟩ := check_open b h now
  · omega
  · rw [hc, h1.1, h1.2.1]

/-- **One probe at a time.** After one is let out, the next call is blocked until that
probe reports back or is given up for lost. -/
theorem one_probe_at_a_time {b b' : Breaker} {now now' : U64} (h : Breaker.check b now = ok (.Probe, b'))
    (hn : now'.val < now.val + lost) : Breaker.check b' now' = ok (.Block, b') := by
  cases ho : b.open_until with
  | none => unfold Breaker.check at h; rw [ho] at h; simp at h
  | some u =>
    obtain ⟨d, b1, hc, h1 | h1⟩ := check_open b ho now
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (h.symm.trans hc))
      obtain ⟨-, rfl, -, -⟩ := h1
      obtain ⟨d, b2, hc', h2 | h2⟩ := check_open { b with probe := some now } (u := u) ho now'
      · have := h2.2.2.2 now rfl; omega
      · rw [hc', h2.1, h2.2.1]
    · have := Prod.mk.inj (RustM.ok_injective (h.symm.trans hc))
      rw [h1.1] at this; cases this.1

/-- **Enough failures in a row open it**, for the whole cooldown. -/
theorem opens_after_failures {b : Breaker} {most : U32} {cooldown now : U64} (probe : Bool)
    (h : most.val ≤ b.failures.val + 1) :
    ∃ b', ∃ u : U64, Breaker.result b most cooldown true probe now = ok b' ∧ b'.open_until = some u ∧
      u.val = reopened now.val cooldown.val := by
  obtain ⟨b', hr, h1, -, h2⟩ := result_failed b most cooldown now probe
  rw [ite_eq_left (Or.inr (by rw [h1]; have : most.val ≤ U32.max := by scalar_tac
                              omega))] at h2
  obtain ⟨u, hu, hv⟩ := h2
  exact ⟨b', u, hr, hu, hv⟩

/-- **A probe that fails opens it again**, for the whole cooldown, and lets go of the probe. -/
theorem a_failed_probe_reopens (b : Breaker) (most : U32) (cooldown now : U64) :
    ∃ b', ∃ u : U64, Breaker.result b most cooldown true true now = ok b' ∧ b'.open_until = some u ∧
      u.val = reopened now.val cooldown.val ∧ b'.probe = none := by
  obtain ⟨b', hr, -, hp, h2⟩ := result_failed b most cooldown now true
  rw [ite_eq_left (Or.inl rfl)] at h2
  obtain ⟨u, hu, hv⟩ := h2
  exact ⟨b', u, hr, hu, hv, by simpa using hp⟩

/-- **A success closes it**, and the count starts again. -/
theorem success_closes (b : Breaker) (most : U32) (cooldown now now' : U64) (probe : Bool) :
    ∃ b', Breaker.result b most cooldown false probe now = ok b' ∧ b'.failures.val = 0 ∧
      Breaker.check b' now' = ok (.Allow, b') := by
  cases probe <;> exact ⟨_, by unfold Breaker.result; simp only [Bool.false_eq_true, ite_true, ite_false, Std.bind_ok]; rfl, by simp, rfl⟩

/-- **It never sticks.** Whatever happened before, once the cooldown is over, and any
probe that is out has had its time, a call is let out. -/
theorem never_stuck (b : Breaker) (now : U64) (h1 : ∀ u, b.open_until = some u → u.val ≤ now.val)
    (h2 : ∀ t, b.probe = some t → t.val + lost ≤ now.val) :
    ∃ d b', Breaker.check b now = ok (d, b') ∧ d ≠ .Block := by
  cases ho : b.open_until with
  | none => exact ⟨.Allow, b, by unfold Breaker.check; rw [ho], by simp⟩
  | some u =>
    obtain ⟨d, b1, hc, h3 | h3⟩ := check_open b ho now
    · exact ⟨d, b1, hc, by rw [h3.1]; simp⟩
    · rcases h3.2.2 with h | ⟨t, ht, h⟩
      · have := h1 u ho; omega
      · have := h2 t ht; omega

/-- It always answers: no panic, no overflow. -/
theorem returns (b : Breaker) (most : U32) (cooldown now : U64) (failed probe : Bool) :
    (∃ r, Breaker.check b now = ok r) ∧ ∃ b', Breaker.result b most cooldown failed probe now = ok b' := by
  constructor
  · cases ho : b.open_until with
    | none => exact ⟨_, by unfold Breaker.check; rw [ho]⟩
    | some u => obtain ⟨d, b1, hc, _⟩ := check_open b ho now; exact ⟨_, hc⟩
  · cases failed with
    | true => obtain ⟨b', h, _⟩ := result_failed b most cooldown now probe; exact ⟨b', h⟩
    | false => obtain ⟨b', h, _⟩ := success_closes b most cooldown now now probe; exact ⟨b', h⟩

end breaker
