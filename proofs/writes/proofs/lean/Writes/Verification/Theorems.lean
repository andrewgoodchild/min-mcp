import Writes.Extraction
import Common
/-! # What is proved about the writes that min-mcp holds back

`Writes.new`, `Writes.begin` and `Writes.settle` are the functions in `src/write_core.rs`,
translated from the Rust that min-mcp runs. To know what is claimed, read the definitions
and section 3. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace writes

/-! ## 1. Definitions -/

abbrev Key := Array U8 32#usize

/-- What has gone on. Overlapping calls are in here too: each asks before it is sent, one
at a time, whatever the others are doing. -/
inductive Event where
  /-- `begin` said to send the write `key`, as number `number`, at a time, to be held for so long. -/
  | sent (key : Key) (number at_ hold : Nat)
  /-- The outcome of write `number` became known. -/
  | settled (number : Nat)

/-- All that min-mcp can do, in any order, as time goes on: `History w events now` says it
can get to where `w` is its state and `events` is what has gone on, the latest first. -/
inductive History : Writes → List Event → Nat → Prop
  | new {w : Writes} : Writes.new = ok w → History w [] 0
  | send {w w' : Writes} {events : List Event} {last : Nat} {key : Key} {now hold number : U64} {room : Usize} :
      History w events last → last ≤ now.val → Writes.begin w key now hold room = ok (.Send number, w') →
      History w' (.sent key number.val now.val hold.val :: events) now.val
  | refuse {w w' : Writes} {events : List Event} {last : Nat} {key : Key} {now hold : U64} {room : Usize}
      {answer : Answer} : History w events last → last ≤ now.val →
      Writes.begin w key now hold room = ok (answer, w') → (∀ n, answer ≠ .Send n) →
      History w' events now.val
  | settle {w w' : Writes} {events : List Event} {last : Nat} {number : U64} :
      History w events last → Writes.settle w number = ok w' →
      History w' (.settled number.val :: events) last

/-! ## 2. Steps on the way -/

abbrev list (w : Writes) : List Sent := Slice.val w.held

theorem same_exact (a b : Key) : ∃ r, same a b = ok r ∧ (r = true ↔ a = b) := by
  have la : a.val.length = 32 := by simpa using a.property
  have lb : b.val.length = 32 := by simpa using b.property
  obtain ⟨r, hr, hiff⟩ := loop_search (body := fun i => same_loop.body a b i) (n := 32)
    (by scalar_tac) (fun k => a.val[k]? ≠ b.val[k]?) false
    (by
      intro i hi hp
      rw [List.getElem?_eq_getElem (by omega), List.getElem?_eq_getElem (by omega)] at hp
      unfold same_loop.body
      rw [ite_eq_left (by rw [UScalar.lt_equiv]; simpa using hi), array_index_total (by omega),
        array_index_total (by omega)]
      simp only [Std.bind_ok]
      rw [ite_eq_left (by simp only [bne_iff_ne, ne_eq]; exact fun e => hp (by rw [e]))])
    (by
      intro i j hi hp hj
      rw [List.getElem?_eq_getElem (by omega), List.getElem?_eq_getElem (by omega)] at hp
      have hp := Option.some.inj (not_not.1 hp)
      unfold same_loop.body
      rw [ite_eq_left (by rw [UScalar.lt_equiv]; simpa using hi), array_index_total (by omega),
        array_index_total (by omega)]
      simp only [Std.bind_ok]
      rw [ite_eq_right (by rw [hp]; simp), hj]; simp only [Std.bind_ok])
    (by
      intro i hi
      unfold same_loop.body
      rw [ite_eq_right (by rw [UScalar.lt_equiv]; simpa using hi)]; rfl)
  refine ⟨r, hr, ?_⟩
  constructor
  · intro h
    apply Std.Array.ext
    apply List.ext_getElem?
    intro k
    by_cases hk : k < 32
    · by_contra hne
      rw [hiff.2 ⟨k, hk, hne⟩] at h; cases h
    · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]
  · intro h
    cases r with
    | true => rfl
    | false => obtain ⟨k, _, hne⟩ := hiff.1 rfl; exact absurd (by rw [h]) hne

theorem unexpired_exact (s : Slice Sent) (now : U64) :
    ∃ v, unexpired s now = ok v ∧ Slice.val v = s.val.filter (fun w => decide (now.val < w.until.val)) := by
  obtain ⟨none, hn, hv⟩ := new_nil (T := Sent)
  obtain ⟨r, hr, hrv⟩ := loop_filter (s := s) (p := fun w => decide (now.val < w.until.val))
    (body := fun (kept, i) => unexpired_loop.body s now kept i)
    (by
      intro kept i h
      simp only [unexpired_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len, decide_eq_true_eq]
      rw [ite_eq_left h, index_total h]; simp only [Std.bind_ok, UScalar.lt_equiv])
    (by
      intro kept i h
      simp only [unexpired_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_right h])
    _ none 0#usize rfl (by rw [hv]; have := s.property; simp only [List.length_nil]; omega)
  exact ⟨r, by unfold unexpired; rw [hn]; simp only [Std.bind_ok]; exact hr, by rw [hrv, hv]; simp⟩

theorem without_exact (s : Slice Sent) (n : U64) :
    ∃ v, without s n = ok v ∧ Slice.val v = s.val.filter (fun w => w.number != n) := by
  obtain ⟨none, hn, hv⟩ := new_nil (T := Sent)
  obtain ⟨r, hr, hrv⟩ := loop_filter (s := s) (p := fun w => w.number != n)
    (body := fun (kept, i) => without_loop.body s n kept i)
    (by
      intro kept i h
      simp only [without_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_left h, index_total h]; simp only [Std.bind_ok])
    (by
      intro kept i h
      simp only [without_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length,
        Std.bind_ok, lt_len]
      rw [ite_eq_right h])
    _ none 0#usize rfl (by rw [hv]; have := s.property; simp only [List.length_nil]; omega)
  exact ⟨r, by unfold without; rw [hn]; simp only [Std.bind_ok]; exact hr, by rw [hrv, hv]; simp⟩

theorem find_exact (s : Slice Sent) (key : Key) :
    ∃ o, find s key = ok o ∧ (o = .None → ∀ w ∈ s.val, w.key ≠ key) ∧
      (∀ t, o = .Some t → ∃ w ∈ s.val, w.key = key ∧ w.until = t) := by
  suffices ∀ (n : Nat) (i : Usize), s.val.length - i.val = n → ∃ o, find_loop s key i = ok o ∧
      (o = .None → ∀ w ∈ s.val.drop i.val, w.key ≠ key) ∧
      (∀ t, o = .Some t → ∃ w ∈ s.val, w.key = key ∧ w.until = t) by
    simpa using this _ 0#usize rfl
  intro n
  induction n with
  | zero =>
    intro i hn
    refine ⟨.None, ?_, ?_, by intro t h; cases h⟩
    · unfold find_loop
      refine loop_done ?_
      simp only [find_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok, lt_len]
      rw [ite_eq_right (by omega)]
    · intro _ w hw; rw [List.drop_eq_nil_of_le (by omega)] at hw; cases hw
  | succ n ih =>
    intro i hn
    have hlt : i.val < s.val.length := by omega
    obtain ⟨r, hr, hiff⟩ := same_exact s.val[i.val].key key
    have hb : find_loop.body s key i =
        (if r then ok (done (some s.val[i.val].until)) else do
          let j ← i + 1#usize
          ok (cont j)) := by
      simp only [find_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]; simp only [Std.bind_ok, hr]
    cases r with
    | true =>
      refine ⟨some s.val[i.val].until, loop_done hb, (by intro h; cases h), ?_⟩
      intro t h; injection h with h
      exact ⟨_, List.getElem_mem hlt, hiff.1 rfl, h⟩
    | false =>
      obtain ⟨j, hj, hjv⟩ := succ_total hlt s.property
      simp only [Bool.false_eq_true, ite_false, hj, Std.bind_ok] at hb
      obtain ⟨o, ho, h1, h2⟩ := ih j (by omega)
      refine ⟨o, by unfold find_loop; rw [loop_cont hb]; exact ho, ?_, h2⟩
      intro hnone w hw
      rw [List.drop_eq_getElem_cons hlt, List.mem_cons] at hw
      rcases hw with hw | hw
      · rw [hw]; intro e; have := hiff.2 e; cases this
      · exact h1 hnone w (by rw [hjv]; exact hw)

/-- What is still held at `now`. -/
def live (w : Writes) (now : Nat) : List Sent := (list w).filter (fun e => decide (now < e.until.val))

/-- All that `begin` can do. -/
theorem begin_exact (w : Writes) (key : Key) (now hold : U64) (room : Usize) :
    ∃ answer w', Writes.begin w key now hold room = ok (answer, w') ∧
      match answer with
      | .Send n => n = w.next ∧ (∀ e ∈ live w now.val, e.key ≠ key) ∧ w'.next.val = w.next.val + 1 ∧
          now.val + hold.val ≤ U64.max ∧
          ∃ e : Sent, list w' = live w now.val ++ [e] ∧ e.key = key ∧ e.number = n ∧ e.until.val = now.val + hold.val
      | .Held t => list w' = live w now.val ∧ w'.next = w.next ∧ ∃ e ∈ live w now.val, e.key = key ∧ e.until = t
      | .Full => list w' = live w now.val ∧ w'.next = w.next ∧ (room.val ≤ (live w now.val).length ∨
          w.next.val = U64.max ∨ U64.max < now.val + hold.val) := by
  have hr : room.val ≤ Usize.max := by scalar_tac
  obtain ⟨s, hs, hsv⟩ := deref_exact w.held
  obtain ⟨v, hv, hvl⟩ := unexpired_exact s now
  obtain ⟨s1, hs1, hsv1⟩ := deref_exact v
  obtain ⟨o, ho, h1, h2⟩ := find_exact s1 key
  rw [hsv1] at h1 h2
  have hvl : Slice.val v = live w now.val := by rw [hvl, hsv]; rfl
  unfold Writes.begin
  have hlen : alloc.vec.Vec.len v = ok (Slice.len v) := rfl
  simp only [hs, Std.bind_ok, hv, hs1, ho]
  cases o with
  | some t =>
    obtain ⟨e, he, hk, hu⟩ := h2 t rfl
    exact ⟨_, _, rfl, hvl, rfl, e, by rw [← hvl]; exact he, hk, hu⟩
  | none =>
    simp only [hlen, Std.bind_ok]
    by_cases hfull : room.val ≤ (Slice.val v).length
    · refine ⟨.Full, _, ite_eq_left (by simpa [UScalar.le_equiv] using hfull), hvl, rfl, Or.inl (by rw [← hvl]; exact hfull)⟩
    rw [ite_eq_right (by simpa [UScalar.le_equiv] using hfull)]
    have hmax : (core.num.U64.MAX).val = U64.max := by
      simp only [core.num.U64.MAX, U64.rMax, U64.max]; simp [U64.numBits, UScalarTy.numBits]
    by_cases hnext : w.next = core.num.U64.MAX
    · exact ⟨.Full, _, ite_eq_left hnext, hvl, rfl, Or.inr (Or.inl (by rw [hnext, hmax]))⟩
    rw [ite_eq_right hnext]
    have hnext : w.next.val < U64.max := by
      have : w.next.val ≠ U64.max := fun e => hnext (UScalar.eq_of_val_eq (by rw [e, hmax]))
      have := w.next.hBounds; scalar_tac
    obtain ⟨room', hroom, hrv⟩ := u64_sub_total (a := core.num.U64.MAX) (b := now) (by rw [hmax]; scalar_tac)
    simp only [hroom, Std.bind_ok]
    have hnow : now.val ≤ U64.max := by scalar_tac
    by_cases hlate : room'.val < hold.val
    · refine ⟨.Full, _, ite_eq_left (by simpa [UScalar.lt_equiv] using hlate), hvl, rfl, Or.inr (Or.inr (by omega))⟩
    rw [ite_eq_right (by simpa [UScalar.lt_equiv] using hlate)]
    obtain ⟨u, hu, huv⟩ := u64_add_total (a := now) (b := hold) (by omega)
    obtain ⟨v1, hv1⟩ := push_total (v := v) (x := ({ key, number := w.next, «until» := u } : Sent)) (by omega)
    obtain ⟨m, hm, hmv⟩ := u64_add_total (a := w.next) (b := 1#u64) (by rw [show (1#u64).val = 1 from rfl]; omega)
    simp only [hu, hv1, hm, Std.bind_ok]
    refine ⟨_, _, rfl, rfl, ?_, by rw [hmv]; rfl, by omega, ⟨_, by rw [← hvl]; exact push_ok hv1, rfl, rfl, huv⟩⟩
    rw [← hvl]; exact h1 rfl

theorem settle_exact (w : Writes) (n : U64) :
    ∃ w', Writes.settle w n = ok w' ∧ w'.next = w.next ∧ list w' = (list w).filter (fun e => e.number != n) := by
  obtain ⟨s, hs, hsv⟩ := deref_exact w.held
  obtain ⟨v, hv, hvl⟩ := without_exact s n
  exact ⟨{ w with held := v }, by unfold Writes.settle; simp only [hs, Std.bind_ok, hv], rfl, by show Slice.val v = List.filter _ (Slice.val w.held); rw [← hsv]; exact hvl⟩

theorem new_exact : ∃ w, Writes.new = ok w ∧ list w = [] ∧ w.next.val = 0 := by
  obtain ⟨v, hv, hvl⟩ := new_nil (T := Sent)
  exact ⟨{ held := v, next := 0#u64 }, by unfold Writes.new; rw [hv]; simp only [Std.bind_ok], hvl, by simp⟩

theorem split_cons {x : Event} {events newer older : List Event} {e : Event} (h : x :: events = newer ++ e :: older) :
    (newer = [] ∧ x = e ∧ events = older) ∨ ∃ rest, newer = x :: rest ∧ events = rest ++ e :: older := by
  cases newer with
  | nil => obtain ⟨h1, h2⟩ := List.cons.inj h; exact Or.inl ⟨rfl, h1, h2⟩
  | cons y rest => obtain ⟨h1, h2⟩ := List.cons.inj h; exact Or.inr ⟨rest, by rw [h1], h2⟩

/-- A write is held as long as it has to be, and what is held is there for a reason. -/
structure Kept (w : Writes) (events : List Event) (now : Nat) : Prop where
  held : ∀ newer older key n t hold, events = newer ++ .sent key n t hold :: older → .settled n ∉ newer →
    now < t + hold → ∃ e ∈ list w, e.key = key ∧ e.number.val = n ∧ e.until.val = t + hold
  reason : ∀ e ∈ list w, ∃ newer older t hold, events = newer ++ .sent e.key e.number.val t hold :: older ∧
    .settled e.number.val ∉ newer ∧ e.until.val = t + hold
  numbers : ∀ key n t hold, .sent key n t hold ∈ events → n < w.next.val

theorem Kept.later {w w' : Writes} {events : List Event} {last now : Nat} (k : Kept w events last) (h : last ≤ now)
    (hl : list w' = live w now) (hn : w'.next = w.next) : Kept w' events now := by
  refine ⟨?_, ?_, by rw [hn]; exact k.numbers⟩
  · intro newer older key n t hold he hs hlt
    obtain ⟨e, hm, h1, h2, h3⟩ := k.held _ _ _ _ _ _ he hs (by omega)
    exact ⟨e, by rw [hl]; exact List.mem_filter.2 ⟨hm, by simp only [decide_eq_true_eq]; omega⟩, h1, h2, h3⟩
  · intro e hm
    rw [hl] at hm
    exact k.reason e (List.mem_filter.1 hm).1

theorem kept {w : Writes} {events : List Event} {now : Nat} (h : History w events now) : Kept w events now := by
  induction h with
  | new hw =>
    obtain ⟨w', hw', hl, _⟩ := new_exact
    rw [RustM.ok_injective (hw.symm.trans hw')]
    exact ⟨by intro newer older _ _ _ _ h; simp at h, by rw [hl]; simp, by simp⟩
  | @settle w w' events last number _ hs ih =>
    obtain ⟨w1, hw1, hn, hl⟩ := settle_exact w number
    obtain rfl := RustM.ok_injective (hs.symm.trans hw1)
    refine ⟨?_, ?_, ?_⟩
    · intro newer older key n t hold he hns hlt
      rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, h1, h2⟩
      · cases h
      · rw [h1, List.mem_cons, not_or] at hns
        obtain ⟨e, hm, h3, h4, h5⟩ := ih.held _ _ _ _ _ _ h2 hns.2 hlt
        have hne : e.number ≠ number := fun e' => hns.1 (by rw [← h4, e'])
        exact ⟨e, by rw [hl]; exact List.mem_filter.2 ⟨hm, by simpa using hne⟩, h3, h4, h5⟩
    · intro e hm
      rw [hl] at hm
      obtain ⟨hm, hne⟩ := List.mem_filter.1 hm
      obtain ⟨newer, older, t, hold, h1, h2, h3⟩ := ih.reason e hm
      refine ⟨.settled number.val :: newer, older, t, hold, by rw [h1]; rfl, ?_, h3⟩
      rw [List.mem_cons, not_or]
      refine ⟨fun e' => ?_, h2⟩
      injection e' with e'
      simp only [bne_iff_ne, ne_eq] at hne
      exact hne (UScalar.eq_of_val_eq e')
    · intro key n t hold hm
      rw [hn]
      rcases List.mem_cons.1 hm with h | h
      · cases h
      · exact ih.numbers _ _ _ _ h
  | @refuse w w' events last key now hold room answer _ hle hb hno ih =>
    obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key now hold room
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
    cases answer with
    | Send n => exact absurd rfl (hno n)
    | Held t => exact ih.later hle hp.1 hp.2.1
    | Full => exact ih.later hle hp.1 hp.2.1
  | @send w w' events last key now hold number room _ hle hb ih =>
    obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key now hold room
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
    obtain ⟨rfl, -, hn, -, e, hl, rfl, he, hu⟩ := hp
    refine ⟨?_, ?_, ?_⟩
    · intro newer older key n t hold' h hns hlt
      rcases split_cons h with ⟨-, h1, -⟩ | ⟨rest, h1, h2⟩
      · injection h1 with h1 h2 h3 h4
        exact ⟨e, by rw [hl]; simp, h1, by rw [he, h2], by rw [hu, h3, h4]⟩
      · rw [h1, List.mem_cons, not_or] at hns
        obtain ⟨x, hm, h3, h4, h5⟩ := ih.held _ _ _ _ _ _ h2 hns.2 (by omega)
        exact ⟨x, by rw [hl]; exact List.mem_append_left _ (List.mem_filter.2 ⟨hm, by simp only [decide_eq_true_eq]; omega⟩), h3, h4, h5⟩
    · intro x hm
      rw [hl, List.mem_append, List.mem_singleton] at hm
      rcases hm with hm | rfl
      · obtain ⟨newer, older, t, hold', h1, h2, h3⟩ := ih.reason x (List.mem_filter.1 hm).1
        exact ⟨_ :: newer, older, t, hold', by rw [h1]; rfl, by simp [h2], h3⟩
      · exact ⟨[], events, now.val, hold.val, by rw [he]; rfl, by simp, hu⟩
    · intro key n t hold' hm
      rcases List.mem_cons.1 hm with h | h
      · injection h with _ h; omega
      · have := ih.numbers _ _ _ _ h; omega

/-! ## 3. The theorems -/

/-- **A write that may have happened is not sent again.** If the same write was sent
twice, then between the two, the outcome of the first became known, or all of its hold
went by. Calls may overlap in any way. -/
theorem never_sent_again {w : Writes} {events : List Event} {now : Nat} (h : History w events now)
    {newer between older : List Event} {key : Key} {n₁ n₂ t₁ t₂ hold₁ hold₂ : Nat}
    (he : events = newer ++ .sent key n₂ t₂ hold₂ :: (between ++ .sent key n₁ t₁ hold₁ :: older)) :
    .settled n₁ ∈ between ∨ t₁ + hold₁ ≤ t₂ := by
  induction h generalizing newer with
  | new _ => simp at he
  | settle _ _ ih =>
    rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, _, h2⟩
    · cases h
    · exact ih h2
  | refuse _ _ _ _ ih => exact ih he
  | @send w w' events last key' now hold number room hh hle hb ih =>
    rcases split_cons he with ⟨-, h1, h2⟩ | ⟨rest, _, h2⟩
    · injection h1 with h1 _ h3 _
      by_contra hc
      rw [not_or] at hc
      obtain ⟨e, hm, hk, _, hu⟩ := (kept hh).held _ _ _ _ _ _ h2 hc.1 (by omega)
      obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key' now hold room
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
      exact hp.2.1 e (List.mem_filter.2 ⟨hm, by simp only [decide_eq_true_eq]; omega⟩) (by rw [hk, h1])
    · exact ih h2

/-- **No two sent writes share a number**, so an outcome can't release the wrong one. -/
theorem numbers_are_unique {w : Writes} {events : List Event} {now : Nat} (h : History w events now)
    {newer older : List Event} {k₁ k₂ : Key} {n₁ n₂ t₁ t₂ hold₁ hold₂ : Nat}
    (he : events = newer ++ .sent k₂ n₂ t₂ hold₂ :: older) (hm : .sent k₁ n₁ t₁ hold₁ ∈ older) : n₁ < n₂ := by
  induction h generalizing newer with
  | new _ => simp at he
  | settle _ _ ih =>
    rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, _, h2⟩
    · cases h
    · exact ih h2
  | refuse _ _ _ _ ih => exact ih he
  | @send w w' events last key' now hold number room hh hle hb ih =>
    rcases split_cons he with ⟨-, h1, h2⟩ | ⟨rest, _, h2⟩
    · injection h1 with _ h1
      obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key' now hold room
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
      have := (kept hh).numbers _ _ _ _ (h2 ▸ hm)
      rw [← h1, hp.1]; exact this
    · exact ih h2

/-- **Nothing is held back without a reason.** If a write is refused as already sent,
the same write was sent before, its outcome isn't known, and its hold isn't over. -/
theorem held_for_a_reason {w w' : Writes} {events : List Event} {last : Nat} (h : History w events last)
    {key : Key} {now hold t : U64} {room : Usize}
    (hb : Writes.begin w key now hold room = ok (.Held t, w')) :
    ∃ newer older n t₁ hold₁, events = newer ++ .sent key n t₁ hold₁ :: older ∧ .settled n ∉ newer ∧
      t.val = t₁ + hold₁ ∧ now.val < t.val := by
  obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key now hold room
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
  obtain ⟨-, -, e, hm, rfl, rfl⟩ := hp
  obtain ⟨hm, hlt⟩ := List.mem_filter.1 hm
  obtain ⟨newer, older, t₁, hold₁, h1, h2, h3⟩ := (kept h).reason e hm
  exact ⟨newer, older, _, t₁, hold₁, h1, h2, h3, by simpa using hlt⟩

/-- **A write whose outcome is known may be sent again**, unless the same write has been
sent since: one that is refused as already sent isn't refused because of this one. -/
theorem settled_is_released {w w' : Writes} {n : U64} (h : Writes.settle w n = ok w') :
    ∀ e ∈ list w', e.number ≠ n := by
  obtain ⟨w1, hw1, _, hl⟩ := settle_exact w n
  obtain rfl := RustM.ok_injective (h.symm.trans hw1)
  intro e hm
  rw [hl] at hm
  simpa using (List.mem_filter.1 hm).2

/-- `begin` always answers: no panic, no endless loop. -/
theorem begin_returns (w : Writes) (key : Key) (now hold : U64) (room : Usize) :
    ∃ r, Writes.begin w key now hold room = ok r := by
  obtain ⟨a, w', h, _⟩ := begin_exact w key now hold room
  exact ⟨_, h⟩

theorem settle_returns (w : Writes) (n : U64) : ∃ w', Writes.settle w n = ok w' := by
  obtain ⟨w', h, _⟩ := settle_exact w n
  exact ⟨_, h⟩

end writes
