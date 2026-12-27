import Aeneas
import CoreModels
/-! Lemmas for all of the proofs: arithmetic, indexing, slices and loops, as
Aeneas models them. Each says what a step returned, if it returned. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error

namespace proofs

abbrev Bytes := List U8

theorem bind_eq_ok' {α β : Type} {x : RustM α} {f : α → RustM β} {r : β} :
    Std.bind x f = ok r ↔ ∃ a, x = ok a ∧ f a = ok r := by
  constructor
  · intro h
    cases x with
    | ret a => exact ⟨a, rfl, by simpa using h⟩
    | vis i k => simp at h
    | div => simp at h
  · rintro ⟨a, rfl, h⟩; simpa using h

theorem bind_eq_ok {α β : Type} {x : RustM α} {f : α → RustM β} {r : β} :
    (x >>= f) = ok r ↔ ∃ a, x = ok a ∧ f a = ok r := bind_eq_ok'

theorem usize_add {a b r : Usize} (h : a + b = ok r) : r.val = a.val + b.val := by
  have := UScalar.add_equiv a b; rw [h] at this; exact this.2.1
theorem u64_add {a b r : U64} (h : a + b = ok r) : r.val = a.val + b.val := by
  have := UScalar.add_equiv a b; rw [h] at this; exact this.2.1
theorem u8_add {a b r : U8} (h : a + b = ok r) : r.val = a.val + b.val := by
  have := UScalar.add_equiv a b; rw [h] at this; exact this.2.1
theorem usize_sub {a b r : Usize} (h : a - b = ok r) : a.val = r.val + b.val := by
  have := UScalar.sub_equiv a b; rw [h] at this; exact this.2.1

theorem push_ok {T : Type} {v r : alloc.vec.Vec T} {x : T} (h : alloc.vec.Vec.push v x = ok r) :
    Slice.val r = Slice.val v ++ [x] := by
  unfold alloc.vec.Vec.push rust_primitives.sequence.seq_push at h
  obtain ⟨s, hs, h⟩ := bind_eq_ok.1 h
  dsimp only at hs
  split at hs
  · have := RustM.ok_injective h; have := RustM.ok_injective hs; subst_vars; simp
  · simp at hs

theorem index_ok {T : Type} {s : Slice T} {i : Usize} {x : T} (h : Slice.index_usize s i = ok x) :
    s.val[i.val]? = some x := by
  unfold Slice.index_usize at h
  rw [Slice.getElem?_Usize_eq] at h
  split at h
  · simp at h
  · rename_i y hy; simp at h; rw [hy, h]

theorem index_total {T : Type} {s : Slice T} {i : Usize} (h : i.val < s.val.length) :
    Slice.index_usize s i = ok s.val[i.val] := by
  unfold Slice.index_usize
  rw [Slice.getElem?_Usize_eq, List.getElem?_eq_getElem h]

theorem next_index {T : Type} {s : Slice T} {i : Usize} (h : i.val < s.val.length) :
    ∃ j : Usize, i + 1#usize = ok j ∧ j.val = i.val + 1 := by
  have hs := s.property
  have := UScalar.add_equiv i 1#usize
  cases hx : i + 1#usize with
  | ret j => rw [hx] at this; exact ⟨j, rfl, by simpa using this.2.1⟩
  | vis e k =>
    rw [hx] at this; cases e
    simp [UScalar.inBounds] at this; scalar_tac
  | div => rw [hx] at this; simp at this

theorem lt_len {T : Type} {s : Slice T} {i : Usize} : (i < Slice.len s) = (i.val < s.val.length) := by
  simp [UScalar.lt_equiv]

/-- One turn of a loop. -/
theorem loop_cont {α β : Type} {body : α → RustM (ControlFlow α β)} {x y : α} (h : body x = ok (cont y)) :
    loop body x = loop body y := by rw [loop, h]; simp
theorem loop_done {α β : Type} {body : α → RustM (ControlFlow α β)} {x : α} {r : β} (h : body x = ok (done r)) :
    loop body x = ok r := by rw [loop, h]; simp

theorem subslice_ok {s r : Slice U8} {i j : Usize}
    (h : rust_primitives.slice.slice_slice s i j = ok r) :
    r.val = (s.val.drop i.val).take (j.val - i.val) ∧ i.val ≤ j.val ∧ j.val ≤ s.val.length := by
  unfold rust_primitives.slice.slice_slice Slice.subslice at h
  split at h
  · rename_i hb
    rw [← RustM.ok_injective h]; simp [List.slice] at *; exact hb
  · simp at h

theorem subslice_total {s : Slice U8} {i j : Usize} (h : i.val ≤ j.val ∧ j.val ≤ s.val.length) :
    ∃ r, rust_primitives.slice.slice_slice s i j = ok r := by
  unfold rust_primitives.slice.slice_slice Slice.subslice
  rw [ite_eq_left (by simpa using h)]; exact ⟨_, rfl⟩

/-- `&s[..j]` -/
theorem upto_ok {s r : Slice U8} {j : Usize}
    (h : core.Slice.Insts.CoreOpsIndexIndex.index
      (core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice U8) s { «end» := j } = ok r) :
    r.val = s.val.take j.val := by
  unfold core.Slice.Insts.CoreOpsIndexIndex.index at h
  obtain ⟨o, h0, h⟩ := bind_eq_ok.1 h
  dsimp only [core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice] at h0
  unfold core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get at h0
  obtain ⟨n, h1, h0⟩ := bind_eq_ok.1 h0
  split at h0
  · obtain ⟨t, h2, h0⟩ := bind_eq_ok.1 h0
    rw [← RustM.ok_injective h0] at h
    dsimp only at h
    rw [← RustM.ok_injective h]; simpa using (subslice_ok h2).1
  · rw [← RustM.ok_injective h0] at h
    dsimp only at h
    simp [core.panicking.internal.panic] at h

theorem upto_total {s : Slice U8} {j : Usize} (hj : j.val ≤ s.val.length) :
    ∃ r, core.Slice.Insts.CoreOpsIndexIndex.index
      (core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice U8) s { «end» := j } = ok r := by
  obtain ⟨r, hr⟩ := subslice_total (s := s) (i := 0#usize) (j := j) ⟨by simp, hj⟩
  refine ⟨r, ?_⟩
  unfold core.Slice.Insts.CoreOpsIndexIndex.index
  dsimp only [core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice]
  unfold core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get
  have : j ≤ Slice.len s := by simpa [UScalar.le_equiv] using hj
  simp only [rust_primitives.slice.slice_length, Std.bind_ok, this, ite_true, hr]

theorem from_ok {s r : Slice U8} {i : Usize}
    (h : core.Slice.Insts.CoreOpsIndexIndex.index
      (core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexSliceSlice U8) s { start := i } = ok r) :
    r.val = s.val.drop i.val := by
  unfold core.Slice.Insts.CoreOpsIndexIndex.index at h
  obtain ⟨o, h0, h⟩ := bind_eq_ok.1 h
  dsimp only [core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexSliceSlice] at h0
  unfold core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get at h0
  obtain ⟨n, h1, h0⟩ := bind_eq_ok.1 h0
  have h1 : n = Slice.len s := (RustM.ok_injective h1).symm
  split at h0
  · obtain ⟨t, h2, h0⟩ := bind_eq_ok.1 h0
    rw [← RustM.ok_injective h0] at h
    dsimp only at h
    rw [← RustM.ok_injective h, (subslice_ok h2).1, h1]
    simp
  · rw [← RustM.ok_injective h0] at h
    dsimp only at h
    simp [core.panicking.internal.panic] at h

theorem between_ok {s r : Slice U8} {i j : Usize}
    (h : core.Slice.Insts.CoreOpsIndexIndex.index
      (core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice U8) s { start := i, «end» := j } = ok r) :
    r.val = (s.val.drop i.val).take (j.val - i.val) := by
  unfold core.Slice.Insts.CoreOpsIndexIndex.index at h
  obtain ⟨o, h0, h⟩ := bind_eq_ok.1 h
  dsimp only [core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice] at h0
  unfold core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get at h0
  split at h0
  · obtain ⟨n, h1, h0⟩ := bind_eq_ok.1 h0
    split at h0
    · obtain ⟨t, h2, h0⟩ := bind_eq_ok.1 h0
      rw [← RustM.ok_injective h0] at h
      dsimp only at h
      rw [← RustM.ok_injective h, (subslice_ok h2).1]
    · rw [← RustM.ok_injective h0] at h
      dsimp only at h
      simp [core.panicking.internal.panic] at h
  · rw [← RustM.ok_injective h0] at h
    dsimp only at h
    simp [core.panicking.internal.panic] at h

/-! ## Loops that search -/

theorem succ_total {i : Usize} {n : Nat} (h : i.val < n) (hn : n ≤ Usize.max) :
    ∃ j : Usize, i + 1#usize = ok j ∧ j.val = i.val + 1 := by
  have := UScalar.add_equiv i 1#usize
  cases hx : i + 1#usize with
  | ret j => rw [hx] at this; exact ⟨j, rfl, by simpa using this.2.1⟩
  | vis e k =>
    rw [hx] at this; cases e
    simp [UScalar.inBounds] at this; scalar_tac
  | div => rw [hx] at this; simp at this

/-- A loop over `0..n` that stops with `found` at the first `i` where `p i`, and
ends with `!found` if there is none. -/
theorem loop_search {body : Usize → RustM (ControlFlow Usize Bool)} {n : Nat} (hn : n ≤ Usize.max)
    (p : Nat → Prop) (found : Bool)
    (hit : ∀ i : Usize, i.val < n → p i.val → body i = ok (done found))
    (miss : ∀ i j : Usize, i.val < n → ¬ p i.val → i + 1#usize = ok j → body i = ok (cont j))
    (last : ∀ i : Usize, ¬ i.val < n → body i = ok (done !found)) :
    ∃ b, loop body 0#usize = ok b ∧ (b = found ↔ ∃ k < n, p k) := by
  suffices ∀ (m : Nat) (i : Usize), n - i.val = m → (∀ k < i.val, ¬ p k) →
      ∃ b, loop body i = ok b ∧ (b = found ↔ ∃ k < n, p k) from this _ 0#usize rfl (by simp)
  intro m
  induction m with
  | zero =>
    intro i hm hno
    refine ⟨!found, loop_done (last i (by omega)), ?_⟩
    constructor
    · intro h; cases found <;> simp at h
    · rintro ⟨k, hk, hp⟩; exact absurd hp (hno k (by omega))
  | succ m ih =>
    intro i hm hno
    have hlt : i.val < n := by omega
    by_cases hp : p i.val
    · exact ⟨found, loop_done (hit i hlt hp), by simp; exact ⟨_, hlt, hp⟩⟩
    · obtain ⟨j, hj, hjv⟩ := succ_total hlt hn
      rw [loop_cont (miss i j hlt hp hj)]
      refine ih j (by omega) (fun k hk => ?_)
      by_cases e : k = i.val
      · rw [e]; exact hp
      · exact hno k (by omega)

end proofs
