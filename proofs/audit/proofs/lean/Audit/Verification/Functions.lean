import Audit.Extraction
/-! What each Rust function in `src/audit_core.rs` computes, as lists of bytes.
Each says: if the call returns, this is what it returned. (It can only fail to
return by running out of address space.) -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error

namespace audit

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

theorem push_all_loop_ok (bytes : Slice U8) : ∀ (n : Nat) (out r : alloc.vec.Vec U8) (i : Usize),
    bytes.val.length - i.val = n → i.val ≤ bytes.val.length → push_all_loop out bytes i = ok r →
    Slice.val r = Slice.val out ++ bytes.val.drop i.val := by
  intro n
  induction n with
  | zero =>
    intro out r i hn hi h
    have hge : ¬ i.val < bytes.val.length := by omega
    rw [push_all_loop, loop_done (r := out) (by
      simp [push_all_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length]; omega)] at h
    rw [← RustM.ok_injective h, List.drop_eq_nil_of_le (by omega), List.append_nil]
  | succ n ih =>
    intro out r i hn hi h
    have hlt : i.val < bytes.val.length := by omega
    obtain ⟨j, hj, hjv⟩ := next_index hlt
    have hb : push_all_loop.body bytes out i =
        (alloc.vec.Vec.push out bytes.val[i.val] >>= fun out1 => ok (cont (out1, j))) := by
      simp only [push_all_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]
      simp only [Std.bind_ok, hj]
      rfl
    have h0 := h
    rw [push_all_loop, loop] at h
    obtain ⟨c, hc, -⟩ := bind_eq_ok'.1 h
    dsimp only at hc
    rw [hb] at hc
    obtain ⟨out1, ho, -⟩ := bind_eq_ok.1 hc
    rw [push_all_loop, loop_cont (y := (out1, j)) (by dsimp only; rw [hb, ho]; simp)] at h0
    rw [ih out1 r j (by omega) (by omega) h0, push_ok ho, hjv, List.append_assoc,
      List.drop_eq_getElem_cons hlt]
    rfl

theorem push_all_ok {bytes : Slice U8} {out r : alloc.vec.Vec U8} (h : push_all out bytes = ok r) :
    Slice.val r = Slice.val out ++ bytes.val := by
  simpa using push_all_loop_ok bytes _ out r 0#usize rfl (by simp) h

theorem same_loop_ok (a b : Slice U8) (hab : a.val.length = b.val.length) : ∀ (n : Nat) (i : Usize),
    a.val.length - i.val = n → i.val ≤ a.val.length →
    same_loop a b i = ok (decide (a.val.drop i.val = b.val.drop i.val)) := by
  intro n
  induction n with
  | zero =>
    intro i hn hi
    rw [same_loop, loop_done (r := true) (by
      simp [same_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length]; omega)]
    rw [List.drop_eq_nil_of_le (by omega), List.drop_eq_nil_of_le (by omega)]; simp
  | succ n ih =>
    intro i hn hi
    have hlt : i.val < a.val.length := by omega
    have hlt' : i.val < b.val.length := by omega
    obtain ⟨j, hj, hjv⟩ := next_index hlt
    have hb : same_loop.body a b i =
        if a.val[i.val] = b.val[i.val] then ok (cont j) else ok (done false) := by
      simp only [same_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt, index_total hlt']
      simp only [Std.bind_ok, hj]
      by_cases he : a.val[i.val] = b.val[i.val] <;> simp [he]
    rw [List.drop_eq_getElem_cons hlt, List.drop_eq_getElem_cons hlt', same_loop]
    by_cases he : a.val[i.val] = b.val[i.val]
    · rw [loop_cont (y := j) (by rw [hb, ite_eq_left he])]
      have := ih j (by omega) (by omega)
      rw [same_loop] at this
      rw [this, hjv, he]; simp only [List.cons.injEq, true_and]
    · rw [loop_done (r := false) (by rw [hb, ite_eq_right he])]
      simp only [List.cons.injEq, he, false_and, decide_false]

theorem same_ok (a b : Slice U8) : same a b = ok (decide (a.val = b.val)) := by
  simp only [same, core.slice.Slice.len, rust_primitives.slice.slice_length]
  by_cases h : a.val.length = b.val.length
  · have := same_loop_ok a b h _ 0#usize rfl (by simp)
    have e : Slice.len a = Slice.len b := by
      apply UScalar.eq_of_val_eq; simpa using h
    simp [e, this]
  · have e : Slice.len a ≠ Slice.len b := by
      intro e; apply h; simpa using congrArg UScalar.val e
    have : a.val ≠ b.val := fun e => h (by rw [e])
    simp only [Std.bind_ok, bne_iff_ne, ne_eq, e, not_false_eq_true, ite_true, this, decide_false]

/-- `n` in decimal, as text. -/
def digit (n : Nat) : U8 := UScalar.ofNatCore (48 + n % 10) (by simp; omega)
def decimal (n : Nat) : Bytes := (if 10 ≤ n then decimal (n / 10) else []) ++ [digit n]

theorem digit_val (n : Nat) : (digit n).val = 48 + n % 10 := by simp [digit]

theorem push_decimal_ok : ∀ (n : U64) (out r : alloc.vec.Vec U8), push_decimal out n = ok r →
    Slice.val r = Slice.val out ++ decimal n.val := by
  suffices ∀ (k : Nat) (n : U64), n.val = k → ∀ (out r : alloc.vec.Vec U8), push_decimal out n = ok r →
      Slice.val r = Slice.val out ++ decimal n.val from fun n => this n.val n rfl
  intro k
  induction k using Nat.strongRecOn with
  | ind k ih =>
    intro n hn out r h
    rw [push_decimal] at h
    obtain ⟨out1, h1, h⟩ := bind_eq_ok.1 h
    obtain ⟨m, hm, h⟩ := bind_eq_ok.1 h
    obtain ⟨d, hd, h⟩ := bind_eq_ok.1 h
    obtain ⟨c, hc, h⟩ := bind_eq_ok.1 h
    have hd := RustM.ok_injective hd
    have hm : m.val = n.val % 10 := by
      have h := UScalar.rem_spec n (y := 10#u64) (by simp)
      rw [hm] at h; simpa using h
    have hc : c = digit n.val := by
      apply UScalar.eq_of_val_eq
      rw [u8_add hc, digit_val, ← hd, UScalar.cast_val_eq, hm]
      simp; omega
    rw [push_ok h, hc, decimal, ← List.append_assoc]
    congr 1
    split at h1
    · rename_i hge
      have hge : 10 ≤ n.val := by simpa [UScalar.le_equiv] using hge
      obtain ⟨q, hq, h1⟩ := bind_eq_ok.1 h1
      have hq : q.val = n.val / 10 := by
        obtain ⟨z, hz, hv⟩ := UScalar.div_spec n (y := 10#u64) (by simp)
        rw [hz] at hq; rw [← RustM.ok_injective hq]; simpa using hv
      rw [ih q.val (by omega) q rfl _ _ h1, hq, ite_eq_left hge]
    · rename_i hge
      have hge : ¬ 10 ≤ n.val := by simpa [UScalar.le_equiv] using hge
      rw [← RustM.ok_injective h1, ite_eq_right hge, List.append_nil]

theorem empty_vec {T : Type} {v : alloc.vec.Vec T} (h : alloc.vec.Vec.new T = ok v) : Slice.val v = [] := by
  unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty at h
  obtain ⟨s, hs, h⟩ := bind_eq_ok.1 h
  rw [← RustM.ok_injective h, ← RustM.ok_injective hs]; rfl

/-- What a tag covers. -/
def signedText (prev : Bytes) (seq : Nat) (head : Bytes) : Bytes :=
  prev ++ [31#u8] ++ decimal seq ++ [31#u8] ++ head ++ [125#u8]

theorem signed_text_ok {prev head : Slice U8} {seq : U64} {r : alloc.vec.Vec U8}
    (h : signed_text prev seq head = ok r) : Slice.val r = signedText prev.val seq.val head.val := by
  unfold signed_text at h
  obtain ⟨t0, h0, h⟩ := bind_eq_ok.1 h
  obtain ⟨t1, h1, h⟩ := bind_eq_ok.1 h
  obtain ⟨t2, h2, h⟩ := bind_eq_ok.1 h
  obtain ⟨t3, h3, h⟩ := bind_eq_ok.1 h
  obtain ⟨t4, h4, h⟩ := bind_eq_ok.1 h
  obtain ⟨t5, h5, h⟩ := bind_eq_ok.1 h
  rw [push_ok h, push_all_ok h5, push_ok h4, push_decimal_ok _ _ _ h3, push_ok h2, push_all_ok h1,
    empty_vec h0]
  simp [signedText, SEPARATOR]

/-- `,"mac":"` -/
def beforeTag : Bytes := [44#u8, 34#u8, 109#u8, 97#u8, 99#u8, 34#u8, 58#u8, 34#u8]

/-- A line: its text but for the closing brace, then the tag, then `"}`. -/
def lineOf (head tag : Bytes) : Bytes := head ++ beforeTag ++ tag ++ [34#u8, 125#u8]

theorem as_slice_ok {N : Usize} {a : Array U8 N} {s : Slice U8} (h : core.array.Array.as_slice a = ok s) :
    s.val = a.val := by
  unfold core.array.Array.as_slice rust_primitives.slice.array_as_slice at h
  rw [← RustM.ok_injective h]; simp [Array.to_slice]

theorem deref_ok {v : alloc.vec.Vec U8} {s : Slice U8}
    (h : alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref v = ok s) : s = v := by
  unfold alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref alloc.vec.Vec.as_slice
    rust_primitives.sequence.seq_to_slice at h
  exact (RustM.ok_injective h).symm

theorem signed_line_ok {M : Type} {I : Mac M} {m : M} {tip next : Tip} {head : Slice U8}
    {line : alloc.vec.Vec U8} (h : signed_line I m tip head = ok (line, next)) :
    ∃ (text : Slice U8) (tag : Array U8 64#usize), I.tag m text = ok tag ∧
      text.val = signedText (Slice.val tip.prev) tip.seq.val head.val ∧
      Slice.val line = lineOf head.val tag.val ∧
      Slice.val next.prev = tag.val ∧ next.seq.val = tip.seq.val + 1 := by
  unfold signed_line at h
  obtain ⟨s, h0, h⟩ := bind_eq_ok.1 h
  obtain ⟨v, h1, h⟩ := bind_eq_ok.1 h
  obtain ⟨s1, h2, h⟩ := bind_eq_ok.1 h
  obtain ⟨tag, h3, h⟩ := bind_eq_ok.1 h
  obtain ⟨l0, h4, h⟩ := bind_eq_ok.1 h
  obtain ⟨l1, h5, h⟩ := bind_eq_ok.1 h
  obtain ⟨s2, h6, h⟩ := bind_eq_ok.1 h
  obtain ⟨l2, h7, h⟩ := bind_eq_ok.1 h
  obtain ⟨s3, h8, h⟩ := bind_eq_ok.1 h
  obtain ⟨l3, h9, h⟩ := bind_eq_ok.1 h
  obtain ⟨l4, h10, h⟩ := bind_eq_ok.1 h
  obtain ⟨l5, h11, h⟩ := bind_eq_ok.1 h
  obtain ⟨p, h12, h⟩ := bind_eq_ok.1 h
  obtain ⟨i, h13, h⟩ := bind_eq_ok.1 h
  have h := RustM.ok_injective h
  simp only [Prod.mk.injEq] at h
  obtain ⟨rfl, rfl⟩ := h
  refine ⟨s1, tag, h3, ?_, ?_, ?_, ?_⟩
  · rw [deref_ok h2, signed_text_ok h1, deref_ok h0]
  · rw [push_ok h11, push_ok h10, push_all_ok h9, push_all_ok h7, push_all_ok h5, empty_vec h4,
      as_slice_ok h8, as_slice_ok h6]
    simp [lineOf, beforeTag, BEFORE_TAG]
  · rw [push_all_ok h12, empty_vec h4, as_slice_ok h8]; rfl
  · simpa using u64_add h13

theorem genesis_ok {tip : Tip} (h : genesis = ok tip) : tip.seq.val = 1 ∧
    Slice.val tip.prev = [103#u8, 101#u8, 110#u8, 101#u8, 115#u8, 105#u8, 115#u8] := by
  unfold genesis at h
  obtain ⟨v, h0, h⟩ := bind_eq_ok.1 h
  obtain ⟨s, h1, h⟩ := bind_eq_ok.1 h
  obtain ⟨p, h2, h⟩ := bind_eq_ok.1 h
  rw [← RustM.ok_injective h]
  refine ⟨by simp, ?_⟩
  rw [push_all_ok h2, empty_vec h0, as_slice_ok h1]; simp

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

theorem check_ok {M : Type} {I : Mac M} {m : M} {tip next : Tip} {line : Slice U8}
    (h : check I m tip line = ok (.Some next)) :
    74 ≤ line.val.length ∧ ∃ head : Slice U8, head.val = line.val.take (line.val.length - 74) ∧
      ∃ l : alloc.vec.Vec U8, signed_line I m tip head = ok (l, next) ∧ Slice.val l = line.val := by
  unfold check at h
  obtain ⟨n, h0, h⟩ := bind_eq_ok.1 h
  have hn : n.val = line.val.length := by
    unfold core.slice.Slice.len rust_primitives.slice.slice_length at h0
    rw [← RustM.ok_injective h0]; simp
  split at h
  · simp at h
  rename_i hge
  have hge : 74 ≤ line.val.length := by simpa [TAIL, UScalar.lt_equiv, hn] using hge
  split at h
  · simp at h
  obtain ⟨k, h1, h⟩ := bind_eq_ok.1 h
  have hk : k.val = line.val.length - 74 := by
    have := usize_sub h1; simp [TAIL] at this; omega
  obtain ⟨head, h2, h⟩ := bind_eq_ok.1 h
  obtain ⟨⟨l, nx⟩, h3, h⟩ := bind_eq_ok.1 h
  obtain ⟨s1, h4, h⟩ := bind_eq_ok.1 h
  obtain ⟨b, h5, h⟩ := bind_eq_ok.1 h
  rw [same_ok] at h5
  have h5 := RustM.ok_injective h5
  split at h
  · rename_i hb
    have hl : s1.val = line.val := by simpa [hb] using h5
    have h := RustM.ok_injective h
    injection h with h
    refine ⟨hge, head, by rw [upto_ok h2, hk], l, by rw [h3, h], ?_⟩
    rw [← hl, deref_ok h4]
  · simp at h

theorem check_total {M : Type} {I : Mac M} {m : M} {tip next : Tip} {head : Slice U8}
    {line : alloc.vec.Vec U8} (h : signed_line I m tip head = ok (line, next)) : check I m tip line = ok (.Some next) := by
  obtain ⟨text, tag, -, -, hl, -, hs⟩ := signed_line_ok h
  have htag : tag.val.length = 64 := by simpa using tag.property
  have hlen : (Slice.val line).length = head.val.length + 74 := by
    rw [hl]; simp [lineOf, beforeTag]
  have hseq : tip.seq ≠ core.num.U64.MAX := by
    intro e
    have := next.seq.hBounds
    have e : tip.seq.val = 2 ^ 64 - 1 := by rw [e]; rfl
    simp at this; omega
  have hge : ¬ Slice.len line < TAIL := by
    have : (Slice.len line).val = (Slice.val line).length := by simp
    simp only [TAIL, UScalar.lt_equiv, this]; simp; omega
  obtain ⟨k, hk, hkv⟩ : ∃ k, Slice.len line - TAIL = ok k ∧ k.val = head.val.length := by
    have := UScalar.sub_equiv (Slice.len line) TAIL
    have hL : (Slice.len line).val = (Slice.val line).length := by simp
    have hT : TAIL.val = 74 := by simp [TAIL]
    cases hx : Slice.len line - TAIL with
    | ret k => rw [hx] at this; exact ⟨k, rfl, by have := this.2.1; omega⟩
    | vis e k => rw [hx] at this; cases e; have := this.2; omega
    | div => rw [hx] at this; simp at this
  obtain ⟨hd, hhd⟩ := upto_total (s := line) (j := k) (by omega)
  have : hd = head := by
    apply Slice.ext
    rw [upto_ok hhd, hkv, hl]; simp [lineOf]
  subst this
  have accept : ∀ s : Slice U8, (do
      let s1 ← (ok s : RustM (Slice U8))
      let b ← same s1 s
      if b then ok (core.option.Option.Some next) else ok core.option.Option.None) = ok (.Some next) := by
    intro s; simp [same_ok]
  unfold check
  simp only [core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok, hge, hseq, ite_false,
    hk, hhd]
  rw [h, Std.bind_ok]
  exact accept line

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

theorem resume_ok {line : Slice U8} {seq : U64} {tip : Tip} (h : resume line seq = ok (.Some tip)) :
    tip.seq.val = seq.val + 1 ∧
    Slice.val tip.prev = (line.val.drop (line.val.length - 66)).take 64 := by
  unfold resume at h
  obtain ⟨n, h0, h⟩ := bind_eq_ok.1 h
  have hn : n.val = line.val.length := by
    unfold core.slice.Slice.len rust_primitives.slice.slice_length at h0
    rw [← RustM.ok_injective h0]; simp
  split at h
  · simp at h
  split at h
  · simp at h
  obtain ⟨k, h1, h⟩ := bind_eq_ok.1 h
  obtain ⟨t, h2, h⟩ := bind_eq_ok.1 h
  obtain ⟨v, h3, h⟩ := bind_eq_ok.1 h
  obtain ⟨e, h4, h⟩ := bind_eq_ok.1 h
  obtain ⟨s, h5, h⟩ := bind_eq_ok.1 h
  obtain ⟨p, h6, h⟩ := bind_eq_ok.1 h
  obtain ⟨q, h7, h⟩ := bind_eq_ok.1 h
  have h := RustM.ok_injective h
  injection h with h
  rw [← h]
  refine ⟨by simpa using u64_add h7, ?_⟩
  have h1 := usize_sub h1
  have h2 := usize_sub h2
  have h4 := usize_add h4
  simp [TAG] at h1 h2 h4
  rw [push_all_ok h6, empty_vec h3, between_ok h5, List.nil_append]
  congr 2 <;> omega

theorem wrote_ok {l l' : Log} {n : Usize} (h : Log.wrote l n = ok l') :
    l'.tip = l.tip ∧ Slice.val l'.pending = (Slice.val l.pending).drop n.val := by
  unfold Log.wrote at h
  obtain ⟨v, h0, h⟩ := bind_eq_ok.1 h
  obtain ⟨k, h1, h⟩ := bind_eq_ok.1 h
  have hk : k.val = (Slice.val l.pending).length := by
    unfold alloc.vec.Vec.len rust_primitives.sequence.seq_len at h1
    rw [← RustM.ok_injective h1]; simp
  split at h
  · obtain ⟨s, h2, h⟩ := bind_eq_ok.1 h
    obtain ⟨r, h3, h⟩ := bind_eq_ok.1 h
    rw [← RustM.ok_injective h]
    refine ⟨rfl, ?_⟩
    rw [push_all_ok h3, empty_vec h0, List.nil_append]
    unfold alloc.vec.Vec.Insts.CoreOpsIndexIndex.index at h2
    obtain ⟨d, h4, h2⟩ := bind_eq_ok.1 h2
    rw [from_ok h2, deref_ok h4]
  · rename_i hge
    rw [← RustM.ok_injective h]
    refine ⟨rfl, ?_⟩
    have : (Slice.val l.pending).length ≤ n.val := by simpa [UScalar.lt_equiv, hk] using hge
    rw [empty_vec h0, List.drop_eq_nil_of_le this]

/-- A line ends up signed only if its text is one line that ends in a brace. -/
theorem add_loop_ok {M : Type} {I : Mac M} {m : M} {q : U64} {p w : alloc.vec.Vec U8} {body : Slice U8} :
    ∀ (n : Nat) (i : Usize) (b : Bool) (t : Tip) (v : alloc.vec.Vec U8), body.val.length - i.val = n →
      i.val ≤ body.val.length → Log.add_loop I q p w m body i = ok (b, t, v) →
      (b = false → t = { seq := q, prev := p } ∧ v = w) ∧
      (b = true → 10#u8 ∉ body.val.drop i.val ∧ ∃ (head : Slice U8) (line : alloc.vec.Vec U8),
        head.val = body.val.take (body.val.length - 1) ∧
        signed_line I m { seq := q, prev := p } head = ok (line, t) ∧
        Slice.val v = Slice.val w ++ Slice.val line ++ [10#u8]) := by
  intro n
  induction n with
  | zero =>
    intro i b t v hn hi h
    rw [Log.add_loop, loop] at h
    obtain ⟨c, hc, h⟩ := bind_eq_ok'.1 h
    unfold Log.add_loop.body at hc
    obtain ⟨k, h0, hc⟩ := bind_eq_ok.1 hc
    have h0 : Slice.len body = k := RustM.ok_injective h0
    have hk : k.val = body.val.length := by rw [← h0]; simp
    rw [ite_eq_right (by rw [UScalar.lt_equiv]; omega)] at hc
    obtain ⟨j, h1, hc⟩ := bind_eq_ok.1 hc
    obtain ⟨s, h2, hc⟩ := bind_eq_ok.1 hc
    obtain ⟨⟨line, nx⟩, h3, hc⟩ := bind_eq_ok.1 hc
    obtain ⟨s1, h4, hc⟩ := bind_eq_ok.1 hc
    obtain ⟨v2, h5, hc⟩ := bind_eq_ok.1 hc
    obtain ⟨v3, h6, hc⟩ := bind_eq_ok.1 hc
    rw [← RustM.ok_injective hc] at h
    have h := RustM.ok_injective h
    simp only [Prod.mk.injEq] at h
    obtain ⟨rfl, rfl, rfl⟩ := h
    refine ⟨by simp, fun _ => ⟨by rw [List.drop_eq_nil_of_le (by omega)]; simp, s, line, ?_, h3, ?_⟩⟩
    · have := usize_sub h1; simp at this
      rw [upto_ok h2]; congr 1; omega
    · rw [push_ok h6, push_all_ok h5, deref_ok h4]
  | succ n ih =>
    intro i b t v hn hi h
    have hlt : i.val < body.val.length := by omega
    obtain ⟨j, hj, hjv⟩ := next_index hlt
    have hb : Log.add_loop.body I q p w m body i =
        if body.val[i.val] = 10#u8 then ok (done (false, { seq := q, prev := p }, w)) else ok (cont j) := by
      simp only [Log.add_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]
      simp only [Std.bind_ok, hj]
    by_cases he : body.val[i.val] = 10#u8
    · rw [Log.add_loop, loop_done (r := (false, { seq := q, prev := p }, w)) (by rw [hb, ite_eq_left he])] at h
      have h := RustM.ok_injective h
      simp only [Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      exact ⟨fun _ => ⟨rfl, rfl⟩, by simp⟩
    · rw [Log.add_loop, loop_cont (y := j) (by rw [hb, ite_eq_right he])] at h
      obtain ⟨ha, hc⟩ := ih j b t v (by omega) (by omega) h
      refine ⟨ha, fun e => ?_⟩
      obtain ⟨hno, r⟩ := hc e
      refine ⟨?_, r⟩
      rw [List.drop_eq_getElem_cons hlt, List.mem_cons, not_or, ← hjv]
      exact ⟨fun e => he e.symm, hno⟩

theorem add_ok {M : Type} {I : Mac M} {m : M} {l l' : Log} {body : Slice U8} {b : Bool}
    (h : Log.add I l m body = ok (b, l')) :
    (b = false → l' = l) ∧
    (b = true → 10#u8 ∉ body.val ∧ ∃ (head : Slice U8) (line : alloc.vec.Vec U8),
      body.val = head.val ++ [125#u8] ∧ signed_line I m l.tip head = ok (line, l'.tip) ∧
      Slice.val l'.pending = Slice.val l.pending ++ Slice.val line ++ [10#u8]) := by
  unfold Log.add at h
  obtain ⟨e, h0, h⟩ := bind_eq_ok.1 h
  split at h
  · have h := RustM.ok_injective h
    simp only [Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h; simp
  obtain ⟨n, h1, h⟩ := bind_eq_ok.1 h
  obtain ⟨k, h2, h⟩ := bind_eq_ok.1 h
  obtain ⟨c, h3, h⟩ := bind_eq_ok.1 h
  split at h
  · have h := RustM.ok_injective h
    simp only [Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h; simp
  rename_i hc
  split at h
  · have h := RustM.ok_injective h
    simp only [Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h; simp
  obtain ⟨⟨b1, t, v⟩, h4, h⟩ := bind_eq_ok.1 h
  have h := RustM.ok_injective h
  simp only [Prod.mk.injEq] at h
  obtain ⟨rfl, rfl⟩ := h
  obtain ⟨hf, ht⟩ := add_loop_ok _ _ _ _ _ rfl (by simp) h4
  refine ⟨fun e => by obtain ⟨rfl, rfl⟩ := hf e; rfl, fun e => ?_⟩
  obtain ⟨hno, head, line, hh, hl, hv⟩ := ht e
  have h1 : Slice.len body = n := RustM.ok_injective h1
  have hn : n.val = body.val.length := by rw [← h1]; simp
  have h2 := usize_sub h2
  have h3 := index_ok h3
  have hc : c = 125#u8 := UScalar.eq_of_val_eq (by simpa using hc)
  refine ⟨by simpa using hno, head, line, ?_, hl, hv⟩
  simp at h2
  have hk : k.val = body.val.length - 1 := by omega
  rw [hk, hc] at h3
  rw [hh, ← List.dropLast_eq_take]
  obtain ⟨hne, hlast⟩ : ∃ hne : body.val ≠ [], body.val.getLast hne = 125#u8 := by
    refine ⟨by rintro e; simp [e] at h3, ?_⟩
    rw [List.getLast_eq_getElem]; exact (List.getElem?_eq_some_iff.1 h3).2
  rw [← hlast, List.dropLast_append_getLast]

end audit
