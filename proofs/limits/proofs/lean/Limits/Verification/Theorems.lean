import Limits.Extraction
import Common
/-! # What is proved about min-mcp's rate limits

`Bucket.new`, `Bucket.take`, `Bucket.refund` and `Bucket.idle` are the functions in
`src/limit_core.rs`, translated from the Rust that min-mcp runs. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace limits

/-! ## 1. Definitions -/

/-- `calls` calls in every `per` nanoseconds, and neither is 0. -/
structure Valid (l : Limit) : Prop where
  calls : 0 < l.calls.val
  per : 0 < l.per_ns.val

/-- No more is owed than `calls` calls cost. -/
def Ok (l : Limit) (b : Bucket) : Prop := b.owed.val ≤ l.per_ns.val * l.calls.val

/-- `Uses l b n b'`: from `b` to `b'`, in any order, some calls were let through, some
were refused, and some were given back. `n` is those let through less those given back.
The times they were asked at needn't be in order. -/
inductive Uses (l : Limit) (b : Bucket) : Int → Bucket → Prop
  | start : Uses l b 0 b
  | yes {n : Int} {b₁ b₂ : Bucket} {now : U64} : Uses l b n b₁ → Bucket.take b₁ l now = ok (.Yes, b₂) → Uses l b (n + 1) b₂
  | wait {n : Int} {b₁ b₂ : Bucket} {now : U64} {w : U128} : Uses l b n b₁ →
      Bucket.take b₁ l now = ok (.Wait w, b₂) → Uses l b n b₂
  | refund {n : Int} {b₁ b₂ : Bucket} {now : U64} : Uses l b n b₁ → Bucket.refund b₁ l now = ok b₂ → Uses l b (n - 1) b₂

/-! ## 2. Steps on the way -/

theorem cast128 {t : UScalarTy} (x : UScalar t) (h : x.val < 2 ^ 128) :
    ∃ y : U128, lift (UScalar.cast .U128 x) = ok y ∧ y.val = x.val :=
  ⟨_, rfl, by simp [UScalar.cast_val_eq, UScalarTy.numBits]; omega⟩

theorem add128 {a b : U128} (h : a.val + b.val < 2 ^ 128) : ∃ r, a + b = ok r ∧ r.val = a.val + b.val := by
  have := UScalar.add_equiv a b
  cases hx : a + b with
  | ret r => rw [hx] at this; exact ⟨r, rfl, this.2.1⟩
  | vis e k => rw [hx] at this; cases e; simp [UScalar.inBounds, UScalarTy.numBits] at this; omega
  | div => rw [hx] at this; simp at this

theorem sub128 {a b : U128} (h : b.val ≤ a.val) : ∃ r, a - b = ok r ∧ r.val = a.val - b.val := by
  have := UScalar.sub_equiv a b
  cases hx : a - b with
  | ret r => rw [hx] at this; exact ⟨r, rfl, by have := this.2.1; omega⟩
  | vis e k => rw [hx] at this; cases e; have := this.2; omega
  | div => rw [hx] at this; simp at this

theorem mul128 {a b : U128} (h : a.val * b.val < 2 ^ 128) : ∃ r, a * b = ok r ∧ r.val = a.val * b.val := by
  have := UScalar.mul_equiv a b
  show ∃ r, UScalar.mul a b = ok r ∧ r.val = a.val * b.val
  cases hx : UScalar.mul a b with
  | ret r => rw [hx] at this; exact ⟨r, rfl, this.2.1⟩
  | vis e k =>
    rw [hx] at this; cases e
    have hm := U128.max_eq
    simp at this; omega
  | div => rw [hx] at this; simp at this

theorem lt32 (l : Limit) : l.calls.val < 2 ^ 32 := by have := l.calls.hBounds; simpa using this
theorem lt64 (x : U64) : x.val < 2 ^ 64 := by have := x.hBounds; simpa using this

theorem most_lt (l : Limit) : l.per_ns.val * l.calls.val < 2 ^ 96 := by
  have := Nat.mul_lt_mul'' (lt64 l.per_ns) (lt32 l); simpa [← Nat.pow_add] using this

/-- What is owed at `now`: what was, less what has been paid since. -/
def owed (l : Limit) (b : Bucket) (now : Nat) : Nat := b.owed.val - (now - b.at.val) * l.calls.val

theorem owed_exact {l : Limit} {b : Bucket} (h : Ok l b) (now : U64) :
    ∃ r, owed_at b l now = ok r ∧ r.val = owed l b now.val := by
  unfold owed_at owed
  by_cases h1 : now.val ≤ b.at.val
  · exact ⟨b.owed, ite_eq_left (by simpa [UScalar.le_equiv] using h1), by rw [Nat.sub_eq_zero_of_le h1]; simp⟩
  rw [ite_eq_right (by simpa [UScalar.le_equiv] using h1)]
  obtain ⟨e, he, hev⟩ := u64_sub_total (a := now) (b := b.at) (by omega)
  rw [he]; simp only [Std.bind_ok]
  by_cases h2 : l.per_ns.val ≤ e.val
  · refine ⟨0#u128, ite_eq_left (by simpa [UScalar.le_equiv] using h2), ?_⟩
    have : b.owed.val ≤ (now.val - b.at.val) * l.calls.val :=
      Nat.le_trans h (Nat.mul_le_mul_right _ (by omega))
    simp; omega
  rw [ite_eq_right (by simpa [UScalar.le_equiv] using h2)]
  obtain ⟨x, hx, hxv⟩ := cast128 e (by have := lt64 e; omega)
  obtain ⟨y, hy, hyv⟩ := cast128 l.calls (by have := lt32 l; omega)
  have hlt : e.val * l.calls.val < 2 ^ 96 :=
    Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ (by omega)) (most_lt l)
  obtain ⟨p, hp, hpv⟩ := mul128 (a := x) (b := y) (by rw [hxv, hyv]; omega)
  rw [hx]; simp only [Std.bind_ok]; rw [hy]; simp only [Std.bind_ok]; rw [hp]; simp only [Std.bind_ok]
  rw [hxv, hyv, hev] at hpv
  by_cases h3 : b.owed.val ≤ p.val
  · exact ⟨0#u128, ite_eq_left (by simpa [UScalar.le_equiv] using h3), by simp; omega⟩
  · rw [ite_eq_right (by simpa [UScalar.le_equiv] using h3)]
    obtain ⟨r, hr, hrv⟩ := sub128 (a := b.owed) (b := p) (by omega)
    exact ⟨r, hr, by omega⟩

theorem later_exact (a b : U64) : ∃ r, later a b = ok r ∧ r.val = max a.val b.val := by
  unfold later
  by_cases h : a.val < b.val
  · exact ⟨b, ite_eq_left (by simpa [UScalar.lt_equiv] using h), by omega⟩
  · exact ⟨a, ite_eq_right (by simpa [UScalar.lt_equiv] using h), by omega⟩

/-- All that `take` can do. -/
theorem take_exact {l : Limit} (hv : Valid l) {b : Bucket} (h : Ok l b) (now : U64) :
    ∃ a b', Bucket.take b l now = ok (a, b') ∧ b'.at.val = max b.at.val now.val ∧
      match a with
      | .Yes => b'.owed.val = owed l b now.val + l.per_ns.val ∧
          owed l b now.val + l.per_ns.val ≤ l.per_ns.val * l.calls.val
      | .Wait w => b'.owed.val = owed l b now.val ∧ l.per_ns.val * l.calls.val < owed l b now.val + l.per_ns.val ∧
          w.val = (owed l b now.val + l.per_ns.val - l.per_ns.val * l.calls.val + (l.calls.val - 1)) / l.calls.val := by
  obtain ⟨o, ho, hov⟩ := owed_exact h now
  obtain ⟨i, hi, hiv⟩ := later_exact b.at now
  obtain ⟨cost, hc, hcv⟩ := cast128 l.per_ns (by have := lt64 l.per_ns; omega)
  obtain ⟨n, hn, hnv⟩ := cast128 l.calls (by have := lt32 l; omega)
  have hm := most_lt l
  have h64 := lt64 l.per_ns
  have h32 := lt32 l
  have hole : o.val ≤ l.per_ns.val * l.calls.val := by rw [hov]; unfold owed; exact Nat.le_trans (Nat.sub_le _ _) h
  obtain ⟨most, hmo, hmov⟩ := mul128 (a := cost) (b := n) (by rw [hcv, hnv]; omega)
  obtain ⟨s, hs, hsv⟩ := add128 (a := o) (b := cost) (by omega)
  rw [hcv, hnv] at hmov
  unfold Bucket.take
  rw [ho]; simp only [Std.bind_ok]; rw [hi]; simp only [Std.bind_ok]; rw [hc]; simp only [Std.bind_ok]
  rw [hn]; simp only [Std.bind_ok]; rw [hmo]; simp only [Std.bind_ok]; rw [hs]; simp only [Std.bind_ok]
  by_cases hle : s.val ≤ most.val
  · refine ⟨_, _, ite_eq_left (by simpa [UScalar.le_equiv] using hle), hiv, ?_⟩
    exact ⟨by show s.val = _; omega, by omega⟩
  rw [ite_eq_right (by simpa [UScalar.le_equiv] using hle)]
  have := hv.calls
  obtain ⟨over, hov1, hovv⟩ := sub128 (a := s) (b := most) (by omega)
  obtain ⟨i3, h3, h3v⟩ := sub128 (a := n) (b := 1#u128) (by simp; omega)
  have h3v : i3.val = l.calls.val - 1 := by simpa [hnv] using h3v
  obtain ⟨i4, h4, h4v⟩ := add128 (a := over) (b := i3) (by omega)
  obtain ⟨i5, h5, h5v⟩ := UScalar.div_spec i4 (y := n) (by omega)
  rw [hov1]; simp only [Std.bind_ok]; rw [h3]; simp only [Std.bind_ok]; rw [h4]; simp only [Std.bind_ok]
  rw [h5]; simp only [Std.bind_ok]
  exact ⟨_, _, rfl, hiv, hov, by omega, by rw [h5v, h4v, hovv, h3v, hnv, hsv, hmov, hcv, hov]⟩

theorem refund_exact {l : Limit} {b : Bucket} (h : Ok l b) (now : U64) :
    ∃ b', Bucket.refund b l now = ok b' ∧ b'.at.val = max b.at.val now.val ∧
      b'.owed.val = owed l b now.val - l.per_ns.val := by
  obtain ⟨o, ho, hov⟩ := owed_exact h now
  obtain ⟨i, hi, hiv⟩ := later_exact b.at now
  obtain ⟨cost, hc, hcv⟩ := cast128 l.per_ns (by have := lt64 l.per_ns; omega)
  unfold Bucket.refund
  rw [ho]; simp only [Std.bind_ok]; rw [hi]; simp only [Std.bind_ok]; rw [hc]; simp only [Std.bind_ok]
  by_cases hlt : cost.val < o.val
  · obtain ⟨r, hr, hrv⟩ := sub128 (a := o) (b := cost) (by omega)
    refine ⟨_, by rw [ite_eq_left (by simpa [UScalar.lt_equiv] using hlt), hr]; simp only [Std.bind_ok]; rfl, hiv, ?_⟩
    show r.val = _; omega
  · refine ⟨_, ite_eq_right (by simpa [UScalar.lt_equiv] using hlt), hiv, ?_⟩
    simp; omega

theorem owed_le {l : Limit} {b : Bucket} (h : Ok l b) (now : Nat) : owed l b now ≤ l.per_ns.val * l.calls.val :=
  Nat.le_trans (Nat.sub_le _ _) h

/-- What is owed goes down by what the time pays for, and no more. -/
theorem owed_ge {l : Limit} {b b' : Bucket} {now : U64} (h : b'.at.val = max b.at.val now.val) :
    (b.owed.val : Int) - (b'.at.val - b.at.val) * l.calls.val ≤ owed l b now.val := by
  have e : ((b'.at.val : Int) - b.at.val) = ((now.val - b.at.val : Nat) : Int) := by omega
  rw [e, ← Int.natCast_mul]; unfold owed; omega

/-! ## 3. The theorems -/

/-- **The limit holds.** Over any stretch of time, however calls overlap, those let
through (less those given back) are at most `calls`, and `calls` more for each `per` that
goes by. Written without a division: n · per ≤ calls · per + calls · time. -/
theorem the_limit_holds {l : Limit} (hv : Valid l) {b b' : Bucket} (h : Ok l b) {n : Int} (u : Uses l b n b') :
    n * l.per_ns.val ≤ l.per_ns.val * l.calls.val + (b'.at.val - b.at.val) * l.calls.val := by
  suffices Ok l b' ∧ (b.owed.val : Int) + n * l.per_ns.val - (b'.at.val - b.at.val) * l.calls.val ≤ b'.owed.val by
    obtain ⟨h1, h2⟩ := this
    have h1 : (b'.owed.val : Int) ≤ l.per_ns.val * l.calls.val := by exact_mod_cast h1
    omega
  induction u with
  | start => exact ⟨h, by simp⟩
  | @yes n b₁ b₂ now _ ht ih =>
    obtain ⟨a, b3, h1, h2, h3⟩ := take_exact hv ih.1 now
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (ht.symm.trans h1))
    have := owed_ge (l := l) h2
    refine ⟨by unfold Ok; omega, ?_⟩
    have := ih.2
    have e : ((b₂.at.val : Int) - b.at.val) * l.calls.val = (b₂.at.val - b₁.at.val) * l.calls.val + (b₁.at.val - b.at.val) * l.calls.val := by ring
    have e' : (n + 1) * (l.per_ns.val : Int) = n * l.per_ns.val + l.per_ns.val := by ring
    rw [e, e']; omega
  | @wait n b₁ b₂ now w _ ht ih =>
    obtain ⟨a, b3, h1, h2, h3⟩ := take_exact hv ih.1 now
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (ht.symm.trans h1))
    have := owed_ge (l := l) h2
    have := owed_le ih.1 now.val
    refine ⟨by unfold Ok; omega, ?_⟩
    have := ih.2
    have e : ((b₂.at.val : Int) - b.at.val) * l.calls.val = (b₂.at.val - b₁.at.val) * l.calls.val + (b₁.at.val - b.at.val) * l.calls.val := by ring
    rw [e]; omega
  | @refund n b₁ b₂ now _ ht ih =>
    obtain ⟨b3, h1, h2, h3⟩ := refund_exact ih.1 now
    obtain rfl := RustM.ok_injective (ht.symm.trans h1)
    have := owed_ge (l := l) h2
    have := owed_le ih.1 now.val
    refine ⟨by unfold Ok; omega, ?_⟩
    have := ih.2
    have e : ((b₂.at.val : Int) - b.at.val) * l.calls.val = (b₂.at.val - b₁.at.val) * l.calls.val + (b₁.at.val - b.at.val) * l.calls.val := by ring
    have e' : (n - 1) * (l.per_ns.val : Int) = n * l.per_ns.val - l.per_ns.val := by ring
    rw [e, e']; omega

/-- A new bucket is one that the other theorems are about, and has all its calls. -/
theorem a_new_bucket_has_all_its_calls (l : Limit) (now : U64) :
    ∃ b, Bucket.new now = ok b ∧ Ok l b ∧ b.owed.val = 0 ∧ b.at = now :=
  ⟨_, rfl, by simp [Ok], by simp, rfl⟩

/-- **Waiting as long as it was told is enough**: a caller that is refused, and asks again
after that long, gets through if no other call went first. -/
theorem waiting_is_enough {l : Limit} (hv : Valid l) {b b' : Bucket} (h : Ok l b) {now now' : U64} {w : U128}
    (ht : Bucket.take b l now = ok (.Wait w, b')) (hw : b'.at.val + w.val ≤ now'.val) :
    ∃ b'', Bucket.take b' l now' = ok (.Yes, b'') := by
  obtain ⟨a, b3, h1, h2, h3⟩ := take_exact hv h now
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (ht.symm.trans h1))
  obtain ⟨h3, h4, h5⟩ := h3
  have hok : Ok l b' := by unfold Ok; have := owed_le h now.val; omega
  obtain ⟨a, b4, h6, h7, h8⟩ := take_exact hv hok now'
  cases a with
  | Yes => exact ⟨_, h6⟩
  | Wait w' =>
    exfalso
    have hc := hv.calls
    have hup : owed l b now.val + l.per_ns.val - l.per_ns.val * l.calls.val ≤ w.val * l.calls.val := by
      rw [h5]
      generalize owed l b now.val + l.per_ns.val - l.per_ns.val * l.calls.val = x
      have := Nat.div_add_mod (x + (l.calls.val - 1)) l.calls.val
      have := Nat.mod_lt (x + (l.calls.val - 1)) hc
      rw [Nat.mul_comm]; omega
    have : w.val * l.calls.val ≤ (now'.val - b'.at.val) * l.calls.val := Nat.mul_le_mul_right _ (by omega)
    have : owed l b' now'.val = b'.owed.val - (now'.val - b'.at.val) * l.calls.val := rfl
    have hp : l.per_ns.val ≤ l.per_ns.val * l.calls.val := Nat.le_mul_of_pos_right _ hc
    omega

/-- **An idle bucket may be forgotten**: from then on, a new one does just the same. -/
theorem an_idle_bucket_is_as_new {l : Limit} {b fresh : Bucket} (h : Ok l b) {now now' : U64}
    (hi : Bucket.idle b l now = ok true) (hn : Bucket.new now = ok fresh) (h1 : b.at.val ≤ now.val)
    (h2 : now.val ≤ now'.val) : Bucket.take b l now' = Bucket.take fresh l now' := by
  obtain ⟨f, hf, hok, hf0, hfa⟩ := a_new_bucket_has_all_its_calls l now
  obtain rfl := RustM.ok_injective (hn.symm.trans hf)
  obtain ⟨o, ho, hov⟩ := owed_exact h now
  have h0 : owed l b now.val = 0 := by
    unfold Bucket.idle at hi
    rw [ho] at hi; simp only [Std.bind_ok] at hi
    have := of_decide_eq_true (RustM.ok_injective hi)
    rw [← hov, this]; simp
  have h0' : owed l b now'.val = 0 := by
    have : (now.val - b.at.val) * l.calls.val ≤ (now'.val - b.at.val) * l.calls.val := Nat.mul_le_mul_right _ (by omega)
    unfold owed at h0 ⊢; omega
  have hfr : owed l fresh now'.val = 0 := by unfold owed; omega
  have key : ∀ (x : Bucket), Ok l x → owed l x now'.val = 0 → x.at.val ≤ now'.val →
      Bucket.take x l now' = Bucket.take { owed := 0#u128, «at» := now' } l now' := by
    intro x hx hx0 hxa
    have hz : Ok l { owed := 0#u128, «at» := now' } := by simp [Ok]
    obtain ⟨o1, e1, v1⟩ := owed_exact hx now'
    obtain ⟨o2, e2, v2⟩ := owed_exact hz now'
    obtain ⟨i1, e3, v3⟩ := later_exact x.at now'
    obtain ⟨i2, e4, v4⟩ := later_exact now' now'
    have : o1 = o2 := UScalar.eq_of_val_eq (by rw [v1, v2, hx0]; simp [owed])
    have : i1 = i2 := UScalar.eq_of_val_eq (by omega)
    subst_vars
    unfold Bucket.take
    rw [e1, e2, e3, e4]
  rw [key b h h0' (by omega), key fresh hok hfr (by rw [hfa]; omega)]

/-- `take` and `refund` always answer: no panic, no overflow. -/
theorem take_returns {l : Limit} (hv : Valid l) {b : Bucket} (h : Ok l b) (now : U64) :
    ∃ a b', Bucket.take b l now = ok (a, b') ∧ Ok l b' := by
  obtain ⟨a, b', h1, h2, h3⟩ := take_exact hv h now
  have := owed_le h now.val
  exact ⟨a, b', h1, by unfold Ok; cases a <;> simp only at h3 <;> omega⟩

theorem refund_returns {l : Limit} {b : Bucket} (h : Ok l b) (now : U64) :
    ∃ b', Bucket.refund b l now = ok b' ∧ Ok l b' := by
  obtain ⟨b', h1, h2, h3⟩ := refund_exact h now
  have := owed_le h now.val
  exact ⟨b', h1, by unfold Ok; omega⟩

end limits
