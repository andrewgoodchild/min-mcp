import Scopes.Extraction
import Common
/-! # What is proved about min-mcp's scope rules

`matches` and `allowed` are the functions in `src/scope_core.rs`, translated from the
Rust that min-mcp runs. The theorems say exactly what they answer, and that they
always answer: no panic, no endless loop. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace scopes

/-! ## 1. Definitions -/

/-- The rules, each a scope and the patterns it grants, and the scopes a caller holds. -/
structure Table where
  rules : List (Bytes × List Bytes)
  held : List Bytes

/-- `policy` reads out `t`. For min-mcp's own, `Held` in `config.rs`, each of these is
one line of Rust that indexes a list. -/
structure Reads {P : Type} (I : Policy P) (policy : P) (t : Table) : Prop where
  rules : ∃ n, I.rules policy = ok n ∧ n.val = t.rules.length
  scope : ∀ (r : Usize) (h : r.val < t.rules.length),
    ∃ s, I.scope policy r = ok s ∧ s.val = t.rules[r.val].1
  patterns : ∀ (r : Usize) (h : r.val < t.rules.length),
    ∃ n, I.patterns policy r = ok n ∧ n.val = t.rules[r.val].2.length
  pattern : ∀ (r i : Usize) (h : r.val < t.rules.length) (h' : i.val < t.rules[r.val].2.length),
    ∃ s, I.pattern policy r i = ok s ∧ s.val = t.rules[r.val].2[i.val]
  held : ∃ n, I.held policy = ok n ∧ n.val = t.held.length
  holds : ∀ (i : Usize) (h : i.val < t.held.length), ∃ s, I.holds policy i = ok s ∧ s.val = t.held[i.val]

/-- `*` -/
def star : U8 := 42#u8

/-- A pattern that ends in `*` is for every id that begins with the rest of it. Any
other is for that one id. -/
def Matches (pattern id : Bytes) : Prop :=
  if pattern.getLast? = some star then pattern.dropLast <+: id else pattern = id

/-- What a caller may see: everything if there are no rules; else what a rule grants to
a scope that the caller holds. -/
def Granted (t : Table) (id : Bytes) : Prop :=
  t.rules = [] ∨ ∃ rule ∈ t.rules, rule.1 ∈ t.held ∧ ∃ pattern ∈ rule.2, Matches pattern id

/-! ## 2. Steps on the way -/

theorem begins_with_exact (text pre : Slice U8) :
    ∃ b, begins_with text pre = ok b ∧ (b = true ↔ pre.val <+: text.val) := by
  unfold begins_with
  simp only [core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok, UScalar.lt_equiv,
    Slice.len_val, Slice.length]
  by_cases hlen : text.val.length < pre.val.length
  · refine ⟨false, by rw [ite_eq_left hlen], ?_⟩
    simp only [Bool.false_eq_true, false_iff]
    intro h; have := h.length_le; omega
  · rw [ite_eq_right hlen]
    obtain ⟨b, hb, hiff⟩ := loop_search (body := fun i => begins_with_loop.body text pre i)
      (n := pre.val.length) pre.property (fun k => text.val[k]? ≠ pre.val[k]?) false
      (by
        intro i hi hp
        have ht : i.val < text.val.length := by omega
        rw [List.getElem?_eq_getElem ht, List.getElem?_eq_getElem hi] at hp
        have hp : text.val[i.val] ≠ pre.val[i.val] := fun e => hp (by rw [e])
        simp only [begins_with_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
          Std.bind_ok, lt_len]
        rw [ite_eq_left hi, index_total ht, index_total hi]
        simp only [Std.bind_ok]
        rw [ite_eq_left (by simpa using hp)])
      (by
        intro i j hi hp hj
        have ht : i.val < text.val.length := by omega
        rw [List.getElem?_eq_getElem ht, List.getElem?_eq_getElem hi] at hp
        have hp : text.val[i.val] = pre.val[i.val] := Option.some.inj (not_not.1 hp)
        simp only [begins_with_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
          Std.bind_ok, lt_len]
        rw [ite_eq_left hi, index_total ht, index_total hi]
        simp only [Std.bind_ok]
        rw [ite_eq_right (by rw [hp]; simp), hj]; simp only [Std.bind_ok])
      (by
        intro i hi
        simp only [begins_with_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
          Std.bind_ok, lt_len]
        rw [ite_eq_right hi]; rfl)
    refine ⟨b, hb, ?_⟩
    rw [List.prefix_iff_getElem?]
    constructor
    · intro h i hi
      by_contra hne
      have := hiff.2 ⟨i, hi, fun e => hne (by rw [e, List.getElem?_eq_getElem hi])⟩
      rw [h] at this; cases this
    · intro h
      cases b with
      | true => rfl
      | false =>
        obtain ⟨k, hk, hne⟩ := hiff.1 rfl
        exact absurd (by rw [h k hk, List.getElem?_eq_getElem hk]) hne

/-! ## 3. The theorems -/

/-- **A pattern matches exactly what the docs say.** -/
theorem matches_exact (pattern id : Slice U8) :
    ∃ b, «matches» pattern id = ok b ∧ (b = true ↔ Matches pattern.val id.val) := by
  have same : pattern.val.getLast? ≠ some star →
      ∃ b, (if (Slice.len id) = Slice.len pattern then begins_with id pattern else ok false) = ok b ∧
        (b = true ↔ Matches pattern.val id.val) := by
    intro hs
    unfold Matches; rw [ite_eq_right hs]
    by_cases hl : id.val.length = pattern.val.length
    · obtain ⟨b, hb, hiff⟩ := begins_with_exact id pattern
      refine ⟨b, by rw [ite_eq_left (UScalar.eq_of_val_eq (by simpa using hl)), hb], hiff.trans ?_⟩
      exact ⟨fun h => h.eq_of_length hl.symm, fun h => by rw [h]⟩
    · refine ⟨false, ite_eq_right (fun e => hl (by simpa using congrArg UScalar.val e)), ?_⟩
      simp only [Bool.false_eq_true, false_iff]
      intro e; exact hl (by rw [e])
  unfold «matches»
  simp only [core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok]
  by_cases h0 : pattern.val = []
  · rw [ite_eq_right (by simp [UScalar.lt_equiv, h0])]
    exact same (by simp [h0])
  have hpos : 0 < pattern.val.length := List.length_pos_iff.2 h0
  rw [ite_eq_left (by simpa [UScalar.lt_equiv] using hpos)]
  obtain ⟨k, hk, hkv⟩ : ∃ k, Slice.len pattern - 1#usize = ok k ∧ k.val = pattern.val.length - 1 := by
    have h := UScalar.sub_equiv (Slice.len pattern) 1#usize
    have h1 : (1#usize).val = 1 := by simp
    have hL : (Slice.len pattern).val = pattern.val.length := by simp
    cases hx : Slice.len pattern - 1#usize with
    | ret k => rw [hx] at h; exact ⟨k, rfl, by have := h.2.1; omega⟩
    | vis e k => rw [hx] at h; cases e; have := h.2; omega
    | div => rw [hx] at h; simp at h
  have hlast : pattern.val.getLast? = some (pattern.val[k.val]'(by omega)) := by
    rw [List.getLast?_eq_getElem?, ← hkv, List.getElem?_eq_getElem (by omega)]
  rw [hk]; simp only [Std.bind_ok]
  rw [index_total (by omega)]; simp only [Std.bind_ok]
  by_cases hs : pattern.val[k.val]'(by omega) = 42#u8
  · rw [ite_eq_left hs]
    obtain ⟨pre, hpre⟩ := upto_total (s := pattern) (j := k) (by omega)
    obtain ⟨b, hb, hiff⟩ := begins_with_exact id pre
    refine ⟨b, by rw [hpre]; simpa using hb, hiff.trans ?_⟩
    unfold Matches
    rw [ite_eq_left (by rw [hlast, hs]; rfl), upto_ok hpre, hkv, List.dropLast_eq_take]
  · rw [ite_eq_right hs]
    exact same (by rw [hlast]; intro e; exact hs (Option.some.inj e))

variable {P : Type} {I : Policy P} {policy : P} {t : Table}

theorem held_exact (h : Reads I policy t) {r : Usize} (hr : r.val < t.rules.length) :
    ∃ b, held I policy r = ok b ∧ (b = true ↔ t.rules[r.val].1 ∈ t.held) := by
  obtain ⟨n, hn, hnv⟩ := h.held
  obtain ⟨s, hs, hsv⟩ := h.scope r hr
  have step : ∀ i : Usize, (hi : i.val < t.held.length) → ∃ b : Bool,
      (b = true ↔ t.held[i.val] = t.rules[r.val].1) ∧
      held_loop.body I policy r i = (if b then ok (done true) else (i + 1#usize >>= fun j => ok (cont j))) := by
    intro i hi
    obtain ⟨x, hx, hxv⟩ := h.holds i hi
    obtain ⟨b, hb, hiff⟩ := begins_with_exact x s
    by_cases hl : x.val.length = s.val.length
    · refine ⟨b, ?_, ?_⟩
      · rw [hiff, ← hxv, ← hsv]
        exact ⟨fun h => (h.eq_of_length hl.symm).symm, fun h => by rw [h]⟩
      · unfold held_loop.body
        rw [hn]; simp only [Std.bind_ok]
        rw [ite_eq_left (by rw [UScalar.lt_equiv]; omega), hs, hx]
        simp only [Std.bind_ok, core.slice.Slice.len, rust_primitives.slice.slice_length]
        rw [ite_eq_left (UScalar.eq_of_val_eq (by simpa using hl)), hb]
        simp only [Std.bind_ok]; rfl
    · refine ⟨false, ?_, ?_⟩
      · simp only [Bool.false_eq_true, false_iff, ← hxv, ← hsv]
        intro e; exact hl (by rw [e])
      · unfold held_loop.body
        rw [hn]; simp only [Std.bind_ok]
        rw [ite_eq_left (by rw [UScalar.lt_equiv]; omega), hs, hx]
        simp only [Std.bind_ok, core.slice.Slice.len, rust_primitives.slice.slice_length]
        rw [ite_eq_right (fun e => hl (by simpa using congrArg UScalar.val e))]; rfl
  obtain ⟨b, hb, hiff⟩ := loop_search (body := fun i => held_loop.body I policy r i) (n := t.held.length)
    (by rw [← hnv]; scalar_tac) (fun k => t.held[k]? = some t.rules[r.val].1) true
    (by
      intro i hi hp
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [List.getElem?_eq_getElem hi] at hp
      rw [he, ite_eq_left (hbi.2 (Option.some.inj hp))])
    (by
      intro i j hi hp hj
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [List.getElem?_eq_getElem hi] at hp
      rw [he, ite_eq_right (fun e => hp (by rw [hbi.1 e])), hj]; simp)
    (by
      intro i hi
      unfold held_loop.body
      rw [hn]; simp only [Std.bind_ok]
      rw [ite_eq_right (by rw [UScalar.lt_equiv]; omega)]; rfl)
  refine ⟨b, hb, hiff.trans ?_⟩
  rw [List.mem_iff_getElem?]
  exact ⟨fun ⟨k, _, hk⟩ => ⟨k, hk⟩, fun ⟨k, hk⟩ => ⟨k, (List.getElem?_eq_some_iff.1 hk).1, hk⟩⟩

theorem covers_exact (h : Reads I policy t) {r : Usize} (hr : r.val < t.rules.length) (id : Slice U8) :
    ∃ b, covers I policy r id = ok b ∧ (b = true ↔ ∃ p ∈ t.rules[r.val].2, Matches p id.val) := by
  obtain ⟨n, hn, hnv⟩ := h.patterns r hr
  have step : ∀ i : Usize, (hi : i.val < t.rules[r.val].2.length) → ∃ b : Bool,
      (b = true ↔ Matches t.rules[r.val].2[i.val] id.val) ∧
      covers_loop.body I policy r id i = (if b then ok (done true) else (i + 1#usize >>= fun j => ok (cont j))) := by
    intro i hi
    obtain ⟨x, hx, hxv⟩ := h.pattern r i hr hi
    obtain ⟨b, hb, hiff⟩ := matches_exact x id
    refine ⟨b, by rw [hiff, hxv], ?_⟩
    unfold covers_loop.body
    rw [hn]; simp only [Std.bind_ok]
    rw [ite_eq_left (by rw [UScalar.lt_equiv]; omega), hx]
    simp only [Std.bind_ok]
    rw [hb]; simp only [Std.bind_ok]; rfl
  obtain ⟨b, hb, hiff⟩ := loop_search (body := fun i => covers_loop.body I policy r id i)
    (n := t.rules[r.val].2.length) (by rw [← hnv]; scalar_tac)
    (fun k => ∃ p, t.rules[r.val].2[k]? = some p ∧ Matches p id.val) true
    (by
      rintro i hi ⟨p, hp, hm⟩
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [List.getElem?_eq_getElem hi] at hp
      rw [he, ite_eq_left (hbi.2 (by rw [Option.some.inj hp]; exact hm))])
    (by
      intro i j hi hp hj
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [he, ite_eq_right (fun e => hp ⟨_, List.getElem?_eq_getElem hi, hbi.1 e⟩), hj]; simp)
    (by
      intro i hi
      unfold covers_loop.body
      rw [hn]; simp only [Std.bind_ok]
      rw [ite_eq_right (by rw [UScalar.lt_equiv]; omega)]; rfl)
  refine ⟨b, hb, hiff.trans ?_⟩
  constructor
  · rintro ⟨k, _, p, hp, hm⟩; exact ⟨p, List.mem_of_getElem? hp, hm⟩
  · rintro ⟨p, hp, hm⟩
    obtain ⟨k, hk⟩ := List.getElem?_of_mem hp
    exact ⟨k, (List.getElem?_eq_some_iff.1 hk).1, p, hk, hm⟩

/-- **A tool is let through exactly when the rules grant it**, and the question is
always answered. -/
theorem allowed_exact (h : Reads I policy t) (id : Slice U8) :
    ∃ b, allowed I policy id = ok b ∧ (b = true ↔ Granted t id.val) := by
  obtain ⟨n, hn, hnv⟩ := h.rules
  unfold allowed
  rw [hn]; simp only [Std.bind_ok]
  by_cases h0 : t.rules = []
  · refine ⟨true, ite_eq_left (UScalar.eq_of_val_eq (by simp [hnv, h0])), by simp [Granted, h0]⟩
  rw [ite_eq_right (fun e => h0 (List.length_eq_zero_iff.1 (by rw [← hnv, e]; simp)))]
  have step : ∀ r : Usize, (hr : r.val < t.rules.length) → ∃ b : Bool,
      (b = true ↔ (t.rules[r.val].1 ∈ t.held ∧ ∃ p ∈ t.rules[r.val].2, Matches p id.val)) ∧
      allowed_loop.body I policy id r = (if b then ok (done true) else (r + 1#usize >>= fun j => ok (cont j))) := by
    intro r hr
    obtain ⟨b, hb, h1⟩ := held_exact h hr
    obtain ⟨c, hc, h2⟩ := covers_exact h hr id
    refine ⟨b && c, by rw [Bool.and_eq_true, h1, h2], ?_⟩
    unfold allowed_loop.body
    rw [hn]; simp only [Std.bind_ok]
    rw [ite_eq_left (by rw [UScalar.lt_equiv]; omega), hb]
    simp only [Std.bind_ok]
    cases b with
    | false => rfl
    | true =>
      simp only [ite_true, hc, Std.bind_ok, Bool.true_and]; rfl
  obtain ⟨b, hb, hiff⟩ := loop_search (body := fun r => allowed_loop.body I policy id r)
    (n := t.rules.length) (by rw [← hnv]; scalar_tac)
    (fun k => ∃ r, t.rules[k]? = some r ∧ r.1 ∈ t.held ∧ ∃ p ∈ r.2, Matches p id.val) true
    (by
      rintro i hi ⟨r, hr, hm⟩
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [List.getElem?_eq_getElem hi] at hr
      rw [he, ite_eq_left (hbi.2 (by rw [Option.some.inj hr]; exact hm))])
    (by
      intro i j hi hp hj
      obtain ⟨b, hbi, he⟩ := step i hi
      rw [he, ite_eq_right (fun e => hp ⟨_, List.getElem?_eq_getElem hi, hbi.1 e⟩), hj]; simp)
    (by
      intro i hi
      unfold allowed_loop.body
      rw [hn]; simp only [Std.bind_ok]
      rw [ite_eq_right (by rw [UScalar.lt_equiv]; omega)]; rfl)
  refine ⟨b, hb, hiff.trans ?_⟩
  simp only [Granted, h0, false_or]
  constructor
  · rintro ⟨k, _, r, hr, hm⟩; exact ⟨r, List.mem_of_getElem? hr, hm⟩
  · rintro ⟨r, hr, hm⟩
    obtain ⟨k, hk⟩ := List.getElem?_of_mem hr
    exact ⟨k, (List.getElem?_eq_some_iff.1 hk).1, r, hk, hm⟩

/-- **The default is no.** Once there are rules, a caller who holds none of their scopes
sees nothing. -/
theorem nothing_granted_nothing_seen (h : Reads I policy t) (hr : t.rules ≠ [])
    (hs : ∀ rule ∈ t.rules, rule.1 ∉ t.held) (id : Slice U8) : allowed I policy id = ok false := by
  obtain ⟨b, hb, hiff⟩ := allowed_exact h id
  cases b with
  | false => exact hb
  | true =>
    rcases hiff.1 rfl with h0 | ⟨r, hm, hh, _⟩
    · exact absurd h0 hr
    · exact absurd hh (hs r hm)

/-- **More scopes never take a tool away.** -/
theorem more_scopes_never_hide {policy' : P} {t' : Table} (h : Reads I policy t) (h' : Reads I policy' t')
    (hr : t'.rules = t.rules) (hs : ∀ s ∈ t.held, s ∈ t'.held) (id : Slice U8)
    (ha : allowed I policy id = ok true) : allowed I policy' id = ok true := by
  obtain ⟨b, hb, hiff⟩ := allowed_exact h id
  obtain ⟨b', hb', hiff'⟩ := allowed_exact h' id
  have hb1 : b = true := RustM.ok_injective (hb.symm.trans ha)
  have : b' = true := hiff'.2 (by
    rcases hiff.1 hb1 with h0 | ⟨r, hm, hh, hp⟩
    · exact Or.inl (by rw [hr, h0])
    · exact Or.inr ⟨r, by rw [hr]; exact hm, hs _ hh, hp⟩)
  rw [hb', this]

/-- **Neither the order of the rules nor that of the scopes matters.** -/
theorem order_does_not_matter {policy' : P} {t' : Table} (h : Reads I policy t) (h' : Reads I policy' t')
    (hr : ∀ r, r ∈ t'.rules ↔ r ∈ t.rules) (hs : ∀ s, s ∈ t'.held ↔ s ∈ t.held) (id : Slice U8) :
    allowed I policy' id = allowed I policy id := by
  obtain ⟨b, hb, hiff⟩ := allowed_exact h id
  obtain ⟨b', hb', hiff'⟩ := allowed_exact h' id
  have he : t'.rules = [] ↔ t.rules = [] := by
    simp only [List.eq_nil_iff_forall_not_mem, hr]
  have : Granted t' id.val ↔ Granted t id.val := by simp only [Granted, he, hr, hs]
  rw [hb, hb', Bool.eq_iff_iff.2 (hiff'.trans (this.trans hiff.symm))]

end scopes
