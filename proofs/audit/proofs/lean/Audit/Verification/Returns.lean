import Audit.Verification.Functions
/-! The functions return: they don't panic, and they don't run for ever. The other
theorems say what holds when a call returns, so they'd say little without this. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace audit

theorem push_total {v : alloc.vec.Vec U8} {x : U8} (h : (Slice.val v).length + 1 ≤ Usize.max) :
    ∃ r, alloc.vec.Vec.push v x = ok r := by
  unfold alloc.vec.Vec.push rust_primitives.sequence.seq_push
  dsimp only
  rw [dif_pos (by simpa using h)]
  exact ⟨_, by simp; rfl⟩

theorem push_all_loop_total (bytes : Slice U8) : ∀ (n : Nat) (out : alloc.vec.Vec U8) (i : Usize),
    bytes.val.length - i.val = n → (Slice.val out).length + n ≤ Usize.max →
    ∃ r, push_all_loop out bytes i = ok r := by
  intro n
  induction n with
  | zero =>
    intro out i hn _
    refine ⟨out, ?_⟩
    rw [push_all_loop, loop_done]
    simp [push_all_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length]; omega
  | succ n ih =>
    intro out i hn hs
    have hlt : i.val < bytes.val.length := by omega
    obtain ⟨j, hj, hjv⟩ := next_index hlt
    obtain ⟨o, ho⟩ := push_total (v := out) (x := bytes.val[i.val]) (by omega)
    have hb : push_all_loop.body bytes out i = ok (cont (o, j)) := by
      simp only [push_all_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]
      simp only [Std.bind_ok, hj, ho]
    obtain ⟨r, hr⟩ := ih o j (by omega) (by rw [push_ok ho, List.length_append]; simp; omega)
    exact ⟨r, by rw [push_all_loop, loop_cont (y := (o, j)) hb]; exact hr⟩

theorem push_all_total {out : alloc.vec.Vec U8} {bytes : Slice U8}
    (h : (Slice.val out).length + bytes.val.length ≤ Usize.max) : ∃ r, push_all out bytes = ok r :=
  push_all_loop_total bytes _ out 0#usize rfl (by simpa using h)

theorem decimal_length : ∀ (k n : Nat), n < 10 ^ (k + 1) → (decimal n).length ≤ k + 1 := by
  intro k
  induction k with
  | zero => intro n h; rw [decimal, ite_eq_right (by omega)]; simp
  | succ k ih =>
    intro n h
    rw [decimal]
    split
    · have := ih (n / 10) (by rw [Nat.div_lt_iff_lt_mul (by omega), ← Nat.pow_succ]; exact h)
      simp; omega
    · simp

theorem u64_decimal (n : U64) : (decimal n.val).length ≤ 20 := by
  have := n.hBounds
  exact decimal_length 19 _ (by simp at this; omega)

theorem push_decimal_total : ∀ (n : U64) (out : alloc.vec.Vec U8),
    (Slice.val out).length + (decimal n.val).length ≤ Usize.max → ∃ r, push_decimal out n = ok r := by
  suffices ∀ (k : Nat) (n : U64), n.val = k → ∀ (out : alloc.vec.Vec U8),
      (Slice.val out).length + (decimal n.val).length ≤ Usize.max → ∃ r, push_decimal out n = ok r from
    fun n => this n.val n rfl
  intro k
  induction k using Nat.strongRecOn with
  | ind k ih =>
    intro n hn out h
    rw [decimal, List.length_append, List.length_singleton] at h
    obtain ⟨o, ho, hlen⟩ : ∃ o, (if n ≥ 10#u64 then (do
        let i ← n / 10#u64
        push_decimal out i) else ok out) = ok o ∧ (Slice.val o).length + 1 ≤ Usize.max := by
      by_cases hge : 10 ≤ n.val
      · obtain ⟨q, hq, hv⟩ := UScalar.div_spec n (y := 10#u64) (by simp)
        have hv : q.val = n.val / 10 := by simpa using hv
        rw [ite_eq_left hge, ← hv] at h
        obtain ⟨r, hr⟩ := ih q.val (by omega) q rfl out (by omega)
        refine ⟨r, ?_, by rw [push_decimal_ok _ _ _ hr, List.length_append]; omega⟩
        rw [ite_eq_left (by simpa [UScalar.le_equiv] using hge), hq, Std.bind_ok, hr]
      · refine ⟨out, ite_eq_right (by simpa [UScalar.le_equiv] using hge), ?_⟩
        rw [ite_eq_right hge] at h; simpa using h
    obtain ⟨m, hm, hmv⟩ : ∃ m, n % 10#u64 = ok m ∧ m.val = n.val % 10 := by
      have h := UScalar.rem_spec n (y := 10#u64) (by simp)
      cases hx : n % 10#u64 with
      | ret m => rw [hx] at h; exact ⟨m, rfl, by simpa using h⟩
      | vis e k => rw [hx] at h; simp at h
      | div => rw [hx] at h; simp at h
    obtain ⟨c, hc⟩ : ∃ c, 48#u8 + UScalar.cast .U8 m = ok c := by
      have h := UScalar.add_equiv 48#u8 (UScalar.cast .U8 m)
      have hv : (UScalar.cast .U8 m).val = m.val % 256 := by rw [UScalar.cast_val_eq]; rfl
      cases hx : 48#u8 + UScalar.cast .U8 m with
      | ret c => exact ⟨c, rfl⟩
      | vis e k =>
        rw [hx] at h; cases e
        have h := h.2
        simp only [UScalar.inBounds, hv] at h; simp at h; omega
      | div => rw [hx] at h; simp at h
    obtain ⟨r, hr⟩ := push_total (x := c) hlen
    refine ⟨r, ?_⟩
    rw [push_decimal, ho, Std.bind_ok, hm, Std.bind_ok, lift, Std.bind_ok, hc, Std.bind_ok, hr]

/-- Signing a line returns, if the digest does and the line fits in memory. -/
theorem signed_line_total {M : Type} {I : Mac M} {m : M} (hI : ∀ t, ∃ r, I.tag m t = ok r) {tip : Tip}
    {head : Slice U8} (hseq : tip.seq.val + 1 < 2 ^ 64)
    (h : (Slice.val tip.prev).length + head.val.length + 100 ≤ Usize.max) :
    ∃ r, signed_line I m tip head = ok r := by
  have hd := u64_decimal tip.seq
  have hnew : alloc.vec.Vec.new U8 = ok (Slice.new U8) := by
    unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty; simp; rfl
  have h0 := empty_vec hnew
  obtain ⟨t1, h1⟩ := push_all_total (out := Slice.new U8) (bytes := tip.prev) (by rw [h0]; simp; omega)
  have e1 := push_all_ok h1
  obtain ⟨t2, h2⟩ := push_total (v := t1) (x := SEPARATOR) (by rw [e1, h0]; simp; omega)
  have e2 := push_ok h2
  obtain ⟨t3, h3⟩ := push_decimal_total tip.seq t2 (by rw [e2, e1, h0]; simp; omega)
  have e3 := push_decimal_ok _ _ _ h3
  obtain ⟨t4, h4⟩ := push_total (v := t3) (x := SEPARATOR) (by rw [e3, e2, e1, h0]; simp; omega)
  have e4 := push_ok h4
  obtain ⟨t5, h5⟩ := push_all_total (out := t4) (bytes := head) (by rw [e4, e3, e2, e1, h0]; simp; omega)
  have e5 := push_all_ok h5
  obtain ⟨t6, h6⟩ := push_total (v := t5) (x := 125#u8) (by rw [e5, e4, e3, e2, e1, h0]; simp; omega)
  have htext : signed_text tip.prev tip.seq head = ok t6 := by
    unfold signed_text
    exact bind_eq_ok.2 ⟨_, hnew, bind_eq_ok.2 ⟨_, h1, bind_eq_ok.2 ⟨_, h2, bind_eq_ok.2 ⟨_, h3, bind_eq_ok.2 ⟨_, h4, bind_eq_ok.2 ⟨_, h5, h6⟩⟩⟩⟩⟩⟩
  obtain ⟨tag, htag⟩ := hI t6
  have h64 : tag.val.length = 64 := by simpa using tag.property
  have hs3 : (Array.to_slice tag).val = tag.val := by simp [Array.to_slice]
  have hs2 : (Array.to_slice BEFORE_TAG).val.length = 8 := by simp [Array.to_slice, BEFORE_TAG]
  obtain ⟨l1, k1⟩ := push_all_total (out := Slice.new U8) (bytes := head) (by rw [h0]; simp)
  have f1 := push_all_ok k1
  obtain ⟨l2, k2⟩ := push_all_total (out := l1) (bytes := Array.to_slice BEFORE_TAG) (by rw [f1, h0, hs2]; simp; omega)
  have f2 := push_all_ok k2
  have g2 : (Slice.val l2).length = head.val.length + 8 := by rw [f2, f1, h0, List.length_append, hs2]; simp
  obtain ⟨l3, k3⟩ := push_all_total (out := l2) (bytes := Array.to_slice tag) (by rw [g2, hs3, h64]; omega)
  have g3 : (Slice.val l3).length = head.val.length + 72 := by
    rw [push_all_ok k3, List.length_append, g2, hs3, h64]
  obtain ⟨l4, k4⟩ := push_total (v := l3) (x := 34#u8) (by omega)
  have g4 : (Slice.val l4).length = head.val.length + 73 := by rw [push_ok k4, List.length_append, g3]; rfl
  obtain ⟨l5, k5⟩ := push_total (v := l4) (x := 125#u8) (by omega)
  obtain ⟨p, k6⟩ := push_all_total (out := Slice.new U8) (bytes := Array.to_slice tag) (by rw [h0, hs3, h64]; simp; omega)
  obtain ⟨q, hq⟩ : ∃ q, tip.seq + 1#u64 = ok q := by
    have h := UScalar.add_equiv tip.seq 1#u64
    cases hx : tip.seq + 1#u64 with
    | ret c => exact ⟨c, rfl⟩
    | vis e k => rw [hx] at h; cases e; have h := h.2; simp [UScalar.inBounds] at h; omega
    | div => rw [hx] at h; simp at h
  refine ⟨(l5, { seq := q, prev := p }), ?_⟩
  unfold signed_line
  exact bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, htext, bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, htag, bind_eq_ok.2 ⟨_, hnew, bind_eq_ok.2 ⟨_, k1, bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, k2, bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, k3, bind_eq_ok.2 ⟨_, k4, bind_eq_ok.2 ⟨_, k5, bind_eq_ok.2 ⟨_, k6, bind_eq_ok.2 ⟨_, hq, rfl⟩⟩⟩⟩⟩⟩⟩⟩⟩⟩⟩⟩⟩⟩

theorem genesis_total : ∃ tip, genesis = ok tip := by
  have hnew : alloc.vec.Vec.new U8 = ok (Slice.new U8) := by
    unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty; simp; rfl
  have hu : 2 ^ 16 ≤ Usize.max := by scalar_tac
  obtain ⟨r, hr⟩ := push_all_total (out := Slice.new U8) (bytes := Array.to_slice (Array.make 7#usize [
    103#u8, 101#u8, 110#u8, 101#u8, 115#u8, 105#u8, 115#u8]))
    (by rw [empty_vec hnew]; simp [Array.to_slice]; omega)
  exact ⟨_, bind_eq_ok.2 ⟨_, hnew, bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, hr, rfl⟩⟩⟩⟩

theorem add_loop_total {M : Type} {I : Mac M} {m : M} (hI : ∀ t, ∃ r, I.tag m t = ok r) {q : U64}
    {p w : alloc.vec.Vec U8} {body : Slice U8} (h0 : body.val ≠ []) (hseq : q.val + 1 < 2 ^ 64)
    (hp : (Slice.val p).length + body.val.length + 100 ≤ Usize.max)
    (hw : (Slice.val w).length + body.val.length + 100 ≤ Usize.max) :
    ∀ (n : Nat) (i : Usize), body.val.length - i.val = n → ∃ r, Log.add_loop I q p w m body i = ok r := by
  have hpos : 0 < body.val.length := List.length_pos_iff.2 h0
  intro n
  induction n with
  | zero =>
    intro i hn
    have hL : (Slice.len body).val = body.val.length := by simp
    obtain ⟨k, hk, hkv⟩ : ∃ k, Slice.len body - 1#usize = ok k ∧ k.val = body.val.length - 1 := by
      have h := UScalar.sub_equiv (Slice.len body) 1#usize
      have h1 : (1#usize).val = 1 := by simp
      cases hx : Slice.len body - 1#usize with
      | ret k => rw [hx] at h; exact ⟨k, rfl, by have := h.2.1; omega⟩
      | vis e k => rw [hx] at h; cases e; have := h.2; omega
      | div => rw [hx] at h; simp at h
    obtain ⟨s, hs⟩ := upto_total (s := body) (j := k) (by omega)
    have hsl : s.val.length = body.val.length - 1 := by rw [upto_ok hs, List.length_take]; omega
    obtain ⟨⟨line, nx⟩, h1⟩ := signed_line_total (tip := { seq := q, prev := p }) (head := s) hI hseq
      (by dsimp only; omega)
    obtain ⟨_, tag, -, -, hl, -, -⟩ := signed_line_ok h1
    have h64 : tag.val.length = 64 := by simpa using tag.property
    have hll : (Slice.val line).length = s.val.length + 74 := by rw [hl]; simp [lineOf, beforeTag, h64]
    obtain ⟨v2, h2⟩ := push_all_total (out := w) (bytes := line) (by rw [hll]; omega)
    obtain ⟨v3, h3⟩ := push_total (v := v2) (x := 10#u8) (by rw [push_all_ok h2, List.length_append, hll]; omega)
    refine ⟨(true, nx, v3), ?_⟩
    rw [Log.add_loop, loop_done]
    unfold Log.add_loop.body
    refine bind_eq_ok.2 ⟨_, rfl, ?_⟩
    rw [ite_eq_right (by rw [UScalar.lt_equiv]; omega)]
    exact bind_eq_ok.2 ⟨_, hk, bind_eq_ok.2 ⟨_, hs, bind_eq_ok.2 ⟨_, h1, bind_eq_ok.2 ⟨_, rfl,
      bind_eq_ok.2 ⟨_, h2, bind_eq_ok.2 ⟨_, h3, rfl⟩⟩⟩⟩⟩⟩
  | succ n ih =>
    intro i hn
    have hlt : i.val < body.val.length := by omega
    obtain ⟨j, hj, hjv⟩ := next_index hlt
    obtain ⟨r, hr⟩ := ih j (by omega)
    have hb : Log.add_loop.body I q p w m body i =
        if body.val[i.val] = 10#u8 then ok (done (false, { seq := q, prev := p }, w)) else ok (cont j) := by
      simp only [Log.add_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]
      simp only [Std.bind_ok, hj]
    by_cases he : body.val[i.val] = 10#u8
    · exact ⟨_, by rw [Log.add_loop, loop_done (by rw [hb, ite_eq_left he])]⟩
    · exact ⟨r, by rw [Log.add_loop, loop_cont (y := j) (by rw [hb, ite_eq_right he])]; exact hr⟩

/-- **Recording a line always comes to an end, and never panics**, if the digest does
and the lines fit in the address space. -/
theorem recording_returns {M : Type} {I : Mac M} {m : M} (hI : ∀ t, ∃ r, I.tag m t = ok r) {l : Log}
    {body : Slice U8} (hp : (Slice.val l.tip.prev).length + body.val.length + 100 ≤ Usize.max)
    (hw : (Slice.val l.pending).length + body.val.length + 100 ≤ Usize.max) :
    ∃ r, Log.add I l m body = ok r := by
  unfold Log.add
  have he : core.slice.Slice.is_empty body = ok (decide (body.val = [])) := by
    unfold core.slice.Slice.is_empty core.slice.Slice.len rust_primitives.slice.slice_length
    simp [UScalar.eq_equiv, List.length_eq_zero_iff]
  by_cases h0 : body.val = []
  · exact ⟨(false, l), bind_eq_ok.2 ⟨_, he, by simp [h0]⟩⟩
  have hpos : 0 < body.val.length := List.length_pos_iff.2 h0
  obtain ⟨k, hk, hkv⟩ : ∃ k, Slice.len body - 1#usize = ok k ∧ k.val = body.val.length - 1 := by
    have h := UScalar.sub_equiv (Slice.len body) 1#usize
    have h1 : (1#usize).val = 1 := by simp
    have hL : (Slice.len body).val = body.val.length := by simp
    cases hx : Slice.len body - 1#usize with
    | ret k => rw [hx] at h; exact ⟨k, rfl, by have := h.2.1; omega⟩
    | vis e k => rw [hx] at h; cases e; have := h.2; omega
    | div => rw [hx] at h; simp at h
  have hi := index_total (s := body) (i := k) (by omega)
  by_cases hc : body.val[k.val] != 125#u8
  · exact ⟨(false, l), bind_eq_ok.2 ⟨_, he, by
      rw [ite_eq_right (by simpa using h0)]
      exact bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, hk, bind_eq_ok.2 ⟨_, hi, by rw [ite_eq_left hc]⟩⟩⟩⟩⟩
  by_cases hs : l.tip.seq = core.num.U64.MAX
  · exact ⟨(false, l), bind_eq_ok.2 ⟨_, he, by
      rw [ite_eq_right (by simpa using h0)]
      exact bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, hk, bind_eq_ok.2 ⟨_, hi, by
        rw [ite_eq_right hc, ite_eq_left hs]⟩⟩⟩⟩⟩
  have hq : l.tip.seq.val + 1 < 2 ^ 64 := by
    have := l.tip.seq.hBounds
    have hne : l.tip.seq.val ≠ 2 ^ 64 - 1 := fun e => hs (UScalar.eq_of_val_eq (by rw [e]; rfl))
    simp at this; omega
  obtain ⟨⟨b, t, v⟩, hr⟩ := add_loop_total (I := I) (m := m) hI h0 hq hp hw _ 0#usize rfl
  exact ⟨_, bind_eq_ok.2 ⟨_, he, by
    rw [ite_eq_right (by simpa using h0)]
    exact bind_eq_ok.2 ⟨_, rfl, bind_eq_ok.2 ⟨_, hk, bind_eq_ok.2 ⟨_, hi, by
      rw [ite_eq_right hc, ite_eq_right hs]
      exact bind_eq_ok.2 ⟨_, hr, rfl⟩⟩⟩⟩⟩⟩

end audit
