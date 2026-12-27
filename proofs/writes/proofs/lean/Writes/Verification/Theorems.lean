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
  /-- `begin` took somebody's word that the write should be sent although write `number` may
  have happened. The write is sent right after. -/
  | confirmed (number : Nat)

/-- What `begin` is told to repeat, if anything, as an event. -/
def withConfirmed : core.option.Option U64 → List Event → List Event
  | .None, events => events
  | .Some n, events => .confirmed n.val :: events

/-- All that min-mcp can do, in any order, as time goes on: `History w events now` says it
can get to where `w` is its state and `events` is what has gone on, the latest first. -/
inductive History : Writes → List Event → Nat → Prop
  | new {w : Writes} : Writes.new = ok w → History w [] 0
  | send {w w' : Writes} {events : List Event} {last : Nat} {key : Key} {again : core.option.Option U64}
      {now hold number : U64} {room : Usize} :
      History w events last → last ≤ now.val → Writes.begin w key again now hold room = ok (.Send number, w') →
      History w' (.sent key number.val now.val hold.val :: withConfirmed again events) now.val
  | refuse {w w' : Writes} {events : List Event} {last : Nat} {key : Key} {again : core.option.Option U64}
      {now hold : U64} {room : Usize} {answer : Answer} : History w events last → last ≤ now.val →
      Writes.begin w key again now hold room = ok (answer, w') → (∀ n, answer ≠ .Send n) →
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
      (∀ t n, o = .Some (t, n) → ∃ w ∈ s.val, w.key = key ∧ w.until = t ∧ w.number = n) := by
  suffices ∀ (n : Nat) (i : Usize), s.val.length - i.val = n → ∃ o, find_loop s key i = ok o ∧
      (o = .None → ∀ w ∈ s.val.drop i.val, w.key ≠ key) ∧
      (∀ t n, o = .Some (t, n) → ∃ w ∈ s.val, w.key = key ∧ w.until = t ∧ w.number = n) by
    simpa using this _ 0#usize rfl
  intro n
  induction n with
  | zero =>
    intro i hn
    refine ⟨.None, ?_, ?_, by intro t n h; cases h⟩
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
        (if r then ok (done (some (s.val[i.val].until, s.val[i.val].number))) else do
          let j ← i + 1#usize
          ok (cont j)) := by
      simp only [find_loop.body, core.slice.Slice.len, rust_primitives.slice.slice_length, Std.bind_ok, lt_len]
      rw [ite_eq_left hlt, index_total hlt]; simp only [Std.bind_ok, hr]
    cases r with
    | true =>
      refine ⟨some (s.val[i.val].until, s.val[i.val].number), loop_done hb, (by intro h; cases h), ?_⟩
      intro t n h; injection h with h; injection h with h h'
      exact ⟨_, List.getElem_mem hlt, hiff.1 rfl, h, h'⟩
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

/-- What is left of the held writes once the one to repeat is taken out. -/
def besides : core.option.Option U64 → List Sent → List Sent
  | .None, l => l
  | .Some n, l => l.filter (fun e => e.number != n)

/-- The write `key` may be sent: none like it is held, or it is the one to repeat. -/
abbrev Meant (l : List Sent) (key : Key) : core.option.Option U64 → Prop
  | .None => ∀ e ∈ l, e.key ≠ key
  | .Some m => ∃ e ∈ l, e.key = key ∧ e.number = m

theorem send_exact (w : Writes) (key : Key) (again : core.option.Option U64) (now hold : U64) (room : Usize) :
    ∃ answer w', Writes.send w key again now hold room = ok (answer, w') ∧
      match answer with
      | .Send n => n = w.next ∧ w'.next.val = w.next.val + 1 ∧ now.val + hold.val ≤ U64.max ∧
          ∃ e : Sent, list w' = besides again (list w) ++ [e] ∧ e.key = key ∧ e.number = n ∧
            e.until.val = now.val + hold.val
      | .Full => list w' = list w ∧ w'.next = w.next ∧ (room.val ≤ (list w).length ∨
          w.next.val = U64.max ∨ U64.max < now.val + hold.val)
      | _ => False := by
  have hr : room.val ≤ Usize.max := by scalar_tac
  unfold Writes.send
  have hlen : alloc.vec.Vec.len w.held = ok (Slice.len w.held) := rfl
  simp only [hlen, Std.bind_ok]
  by_cases hfull : room.val ≤ (Slice.val w.held).length
  · exact ⟨.Full, _, ite_eq_left (by simpa [UScalar.le_equiv] using hfull), rfl, rfl, Or.inl hfull⟩
  rw [ite_eq_right (by simpa [UScalar.le_equiv] using hfull)]
  have hmax : (core.num.U64.MAX).val = U64.max := by
    simp only [core.num.U64.MAX, U64.rMax, U64.max]; simp [U64.numBits, UScalarTy.numBits]
  by_cases hnext : w.next = core.num.U64.MAX
  · exact ⟨.Full, _, ite_eq_left hnext, rfl, rfl, Or.inr (Or.inl (by rw [hnext, hmax]))⟩
  rw [ite_eq_right hnext]
  have hnext : w.next.val < U64.max := by
    have : w.next.val ≠ U64.max := fun e => hnext (UScalar.eq_of_val_eq (by rw [e, hmax]))
    have := w.next.hBounds; scalar_tac
  obtain ⟨room', hroom, hrv⟩ := u64_sub_total (a := core.num.U64.MAX) (b := now) (by rw [hmax]; scalar_tac)
  simp only [hroom, Std.bind_ok]
  have hnow : now.val ≤ U64.max := by scalar_tac
  by_cases hlate : room'.val < hold.val
  · exact ⟨.Full, _, ite_eq_left (by simpa [UScalar.lt_equiv] using hlate), rfl, rfl, Or.inr (Or.inr (by omega))⟩
  rw [ite_eq_right (by simpa [UScalar.lt_equiv] using hlate)]
  obtain ⟨u, hu, huv⟩ := u64_add_total (a := now) (b := hold) (by omega)
  obtain ⟨m, hm, hmv⟩ := u64_add_total (a := w.next) (b := 1#u64) (by rw [show (1#u64).val = 1 from rfl]; omega)
  cases again with
  | none =>
    obtain ⟨v1, hv1⟩ := push_total (v := w.held) (x := ({ key, number := w.next, «until» := u } : Sent)) (by omega)
    simp only [hu, hv1, hm, Std.bind_ok]
    exact ⟨_, _, rfl, rfl, by rw [hmv]; rfl, by omega, _, push_ok hv1, rfl, rfl, huv⟩
  | some n =>
    obtain ⟨s, hs, hsv⟩ := deref_exact w.held
    obtain ⟨v, hv, hvl⟩ := without_exact s n
    rw [hsv] at hvl
    have hle : (Slice.val v).length ≤ (Slice.val w.held).length := by rw [hvl]; exact List.length_filter_le _ _
    obtain ⟨v1, hv1⟩ := push_total (v := v) (x := ({ key, number := w.next, «until» := u } : Sent)) (by omega)
    simp only [hs, hv, hu, hv1, hm, Std.bind_ok]
    exact ⟨_, _, rfl, rfl, by rw [hmv]; rfl, by omega, _,
      by show Slice.val v1 = _; rw [push_ok hv1, hvl]; rfl, rfl, rfl, huv⟩

/-- All that `begin` can do. -/
theorem begin_exact (w : Writes) (key : Key) (again : core.option.Option U64) (now hold : U64) (room : Usize) :
    ∃ answer w', Writes.begin w key again now hold room = ok (answer, w') ∧
      match answer with
      | .Send n => n = w.next ∧ Meant (live w now.val) key again ∧
          w'.next.val = w.next.val + 1 ∧ now.val + hold.val ≤ U64.max ∧
          ∃ e : Sent, list w' = besides again (live w now.val) ++ [e] ∧ e.key = key ∧ e.number = n ∧
            e.until.val = now.val + hold.val
      | .Held t n => list w' = live w now.val ∧ w'.next = w.next ∧ again ≠ .Some n ∧
          ∃ e ∈ live w now.val, e.key = key ∧ e.until = t ∧ e.number = n
      | .Gone => list w' = live w now.val ∧ w'.next = w.next ∧ again ≠ .None ∧ ∀ e ∈ live w now.val, e.key ≠ key
      | .Full => list w' = live w now.val ∧ w'.next = w.next ∧ (room.val ≤ (live w now.val).length ∨
          w.next.val = U64.max ∨ U64.max < now.val + hold.val) := by
  obtain ⟨s, hs, hsv⟩ := deref_exact w.held
  obtain ⟨v, hv, hvl⟩ := unexpired_exact s now
  obtain ⟨s1, hs1, hsv1⟩ := deref_exact v
  obtain ⟨o, ho, h1, h2⟩ := find_exact s1 key
  rw [hsv1] at h1 h2
  have hvl : Slice.val v = live w now.val := by rw [hvl, hsv]; rfl
  rw [hvl] at h1 h2
  obtain ⟨a, w', hsend, hp⟩ := send_exact { w with held := v } key again now hold room
  rw [show list { w with held := v } = live w now.val from hvl] at hp
  unfold Writes.begin
  simp only [hs, Std.bind_ok, hv, hs1, ho]
  cases o with
  | some p =>
    obtain ⟨t, n⟩ := p
    obtain ⟨e, he, hk, hu, hn⟩ := h2 t n rfl
    cases again with
    | none =>
      simp only [Std.bind_ok, Bool.false_eq_true, ite_false]
      exact ⟨.Held t n, { w with held := v }, rfl, hvl, rfl, (by intro h; cases h), e, he, hk, hu, hn⟩
    | some m =>
      simp only [Std.bind_ok, decide_eq_true_eq]
      by_cases hm : m = n
      · refine ⟨a, w', (ite_eq_left hm).trans hsend, ?_⟩
        cases a with
        | Send k => exact ⟨hp.1, ⟨e, he, hk, by rw [hn, hm]⟩, hp.2⟩
        | Full => exact hp
        | Held _ _ => exact hp.elim
        | Gone => exact hp.elim
      · exact ⟨.Held t n, { w with held := v }, ite_eq_right hm, hvl, rfl, (by intro h; injection h with h; exact hm h), e, he, hk, hu, hn⟩
  | none =>
    cases again with
    | none =>
      refine ⟨a, w', by simpa [core.option.Option.is_some] using hsend, ?_⟩
      cases a with
      | Send k => exact ⟨hp.1, h1 rfl, hp.2⟩
      | Full => exact hp
      | Held _ _ => exact hp.elim
      | Gone => exact hp.elim
    | some m => exact ⟨.Gone, { w with held := v }, by simp [core.option.Option.is_some], hvl, rfl, (by intro h; cases h), h1 rfl⟩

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

/-- Write `n` need not be held any more: its outcome is known, or somebody had it repeated. -/
def Released (n : Nat) (events : List Event) : Prop := .settled n ∈ events ∨ .confirmed n ∈ events

/-- A write is held as long as it has to be, and what is held is there for a reason. `l` is
what is held, and `next` the next number. -/
structure Kept (l : List Sent) (next : Nat) (events : List Event) (now : Nat) : Prop where
  held : ∀ newer older key n t hold, events = newer ++ .sent key n t hold :: older → ¬ Released n newer →
    now < t + hold → ∃ e ∈ l, e.key = key ∧ e.number.val = n ∧ e.until.val = t + hold
  reason : ∀ e ∈ l, ∃ newer older t hold, events = newer ++ .sent e.key e.number.val t hold :: older ∧
    ¬ Released e.number.val newer ∧ e.until.val = t + hold
  numbers : ∀ key n t hold, .sent key n t hold ∈ events → n < next
  used : ∀ n, .confirmed n ∈ events → n < next ∧ ∀ e ∈ l, e.number.val ≠ n
  one_each : l.Pairwise (fun a b => a.key ≠ b.key)

theorem Kept.later {l : List Sent} {next : Nat} {events : List Event} {last now : Nat}
    (k : Kept l next events last) (h : last ≤ now) :
    Kept (l.filter (fun e => decide (now < e.until.val))) next events now := by
  refine ⟨?_, fun e hm => k.reason e (List.mem_filter.1 hm).1, k.numbers,
    fun n hn => ⟨(k.used n hn).1, fun e hm => (k.used n hn).2 e (List.mem_filter.1 hm).1⟩, k.one_each.filter _⟩
  intro newer older key n t hold he hs hlt
  obtain ⟨e, hm, h1, h2, h3⟩ := k.held _ _ _ _ _ _ he hs (by omega)
  exact ⟨e, List.mem_filter.2 ⟨hm, by simp only [decide_eq_true_eq]; omega⟩, h1, h2, h3⟩

/-- One write is let go, for one of the two reasons there are. -/
theorem Kept.release {l : List Sent} {next : Nat} {events : List Event} {now : Nat} {x : Event} {number : U64}
    (k : Kept l next events now)
    (hx : x = .settled number.val ∨ (x = .confirmed number.val ∧ number.val < next)) :
    Kept (l.filter (fun e => e.number != number)) next (x :: events) now := by
  have hne : ∀ key n t hold, x ≠ .sent key n t hold := by
    intro _ _ _ _ h; rcases hx with hx | ⟨hx, -⟩ <;> rw [hx] at h <;> cases h
  have hrel : ∀ rest, Released number.val (x :: rest) := by
    intro rest; rcases hx with hx | ⟨hx, -⟩ <;> simp [Released, hx]
  refine ⟨?_, ?_, ?_, ?_, k.one_each.filter _⟩
  · intro newer older key n t hold he hns hlt
    rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, h1, h2⟩
    · exact absurd h (hne _ _ _ _)
    · rw [h1] at hns
      have hr : ¬ Released n rest := fun h => hns (h.imp (List.mem_cons_of_mem _) (List.mem_cons_of_mem _))
      obtain ⟨e, hm, h3, h4, h5⟩ := k.held _ _ _ _ _ _ h2 hr hlt
      have hne : e.number ≠ number := fun e' => hns (by rw [← h4, e']; exact hrel rest)
      exact ⟨e, List.mem_filter.2 ⟨hm, by simpa using hne⟩, h3, h4, h5⟩
  · intro e hm
    obtain ⟨hm, hn⟩ := List.mem_filter.1 hm
    obtain ⟨newer, older, t, hold, h1, h2, h3⟩ := k.reason e hm
    refine ⟨x :: newer, older, t, hold, by rw [h1]; rfl, ?_, h3⟩
    simp only [bne_iff_ne, ne_eq] at hn
    have hn : e.number.val ≠ number.val := fun h => hn (UScalar.eq_of_val_eq h)
    rintro (h | h) <;> rcases List.mem_cons.1 h with h | h
    · rcases hx with hx | ⟨hx, -⟩ <;> rw [hx] at h <;> first | (injection h with h; exact hn h) | cases h
    · exact h2 (Or.inl h)
    · rcases hx with hx | ⟨hx, -⟩ <;> rw [hx] at h <;> first | (injection h with h; exact hn h) | cases h
    · exact h2 (Or.inr h)
  · intro key n t hold hm
    rcases List.mem_cons.1 hm with h | h
    · exact absurd h.symm (hne _ _ _ _)
    · exact k.numbers _ _ _ _ h
  · intro n hm
    rcases List.mem_cons.1 hm with h | h
    · rcases hx with hx | ⟨hx, hlt⟩
      · rw [hx] at h; cases h
      rw [hx] at h; injection h with h
      refine ⟨by omega, fun e hm => ?_⟩
      have := (List.mem_filter.1 hm).2
      simp only [bne_iff_ne, ne_eq] at this
      rw [h]; exact fun h => this (UScalar.eq_of_val_eq h)
    · exact ⟨(k.used n h).1, fun e hm => (k.used n h).2 e (List.mem_filter.1 hm).1⟩

/-- One write is sent, when none like it is held. -/
theorem Kept.add {l : List Sent} {next : Nat} {events : List Event} {now hold : Nat} {e : Sent}
    (k : Kept l next events now) (hn : e.number.val = next) (hu : e.until.val = now + hold)
    (hk : ∀ x ∈ l, x.key ≠ e.key) :
    Kept (l ++ [e]) (next + 1) (.sent e.key e.number.val now hold :: events) now := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro newer older key n t hold' h hns hlt
    rcases split_cons h with ⟨-, h1, -⟩ | ⟨rest, h1, h2⟩
    · injection h1 with h1 h2 h3 h4
      exact ⟨e, by simp, h1, h2, by rw [hu, h3, h4]⟩
    · rw [h1] at hns
      obtain ⟨x, hm, h3⟩ := k.held _ _ _ _ _ _ h2
        (fun h => hns (h.imp (List.mem_cons_of_mem _) (List.mem_cons_of_mem _))) hlt
      exact ⟨x, List.mem_append_left _ hm, h3⟩
  · intro x hm
    rcases List.mem_append.1 hm with hm | hm
    · obtain ⟨newer, older, t, hold', h1, h2, h3⟩ := k.reason x hm
      exact ⟨_ :: newer, older, t, hold', by rw [h1]; rfl, by simpa [Released] using h2, h3⟩
    · obtain rfl := List.mem_singleton.1 hm
      exact ⟨[], events, now, hold, rfl, by simp [Released], hu⟩
  · intro key n t hold' hm
    rcases List.mem_cons.1 hm with h | h
    · injection h with _ h; omega
    · have := k.numbers _ _ _ _ h; omega
  · intro n hm
    rcases List.mem_cons.1 hm with h | h
    · cases h
    · obtain ⟨h1, h2⟩ := k.used n h
      refine ⟨by omega, fun x hx => ?_⟩
      rcases List.mem_append.1 hx with hx | hx
      · exact h2 x hx
      · rw [List.mem_singleton.1 hx]; omega
  · refine List.pairwise_append.2 ⟨k.one_each, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb
    rw [List.mem_singleton.1 hb]; exact hk a ha

/-- Of the writes held, once the one to repeat is taken out, none is like the one to be sent. -/
theorem none_like {l : List Sent} {key : Key} {again : core.option.Option U64}
    (one : l.Pairwise (fun a b => a.key ≠ b.key))
    (h : Meant l key again) : ∀ x ∈ besides again l, x.key ≠ key := by
  cases again with
  | none => exact h
  | some m =>
    obtain ⟨e, he, hk, hn⟩ := h
    intro x hx
    obtain ⟨hx, hxn⟩ := List.mem_filter.1 hx
    have hxe : x ≠ e := by rintro rfl; simp [hn] at hxn
    rw [← hk]
    have : Std.Symm (fun a b : Sent => a.key ≠ b.key) := ⟨fun _ _ h => h.symm⟩
    exact one.forall hx he hxe

theorem kept {w : Writes} {events : List Event} {now : Nat} (h : History w events now) :
    Kept (list w) w.next.val events now := by
  induction h with
  | new hw =>
    obtain ⟨w', hw', hl, _⟩ := new_exact
    rw [RustM.ok_injective (hw.symm.trans hw'), hl]
    exact ⟨by intro newer older _ _ _ _ h; simp at h, by simp, by simp, by simp, List.Pairwise.nil⟩
  | @settle w w' events last number _ hs ih =>
    obtain ⟨w1, hw1, hn, hl⟩ := settle_exact w number
    obtain rfl := RustM.ok_injective (hs.symm.trans hw1)
    rw [hl, hn]
    exact ih.release (Or.inl rfl)
  | @refuse w w' events last key again now hold room answer _ hle hb hno ih =>
    obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key again now hold room
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
    cases answer with
    | Send n => exact absurd rfl (hno n)
    | Held t n => rw [hp.1, hp.2.1]; exact ih.later hle
    | Gone => rw [hp.1, hp.2.1]; exact ih.later hle
    | Full => rw [hp.1, hp.2.1]; exact ih.later hle
  | @send w w' events last key again now hold number room _ hle hb ih =>
    obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key again now hold room
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
    obtain ⟨hnum, hmeant, hn, -, e, hl, rfl, he, hu⟩ := hp
    have k := ih.later hle
    have like := none_like k.one_each hmeant
    rw [hl, hn, ← he]
    refine Kept.add ?_ (by rw [he, hnum]) hu like
    cases again with
    | none => exact k
    | some m =>
      obtain ⟨x, hx, -, hxn⟩ := hmeant
      obtain ⟨newer, older, t, hold', h1, -, -⟩ := k.reason x hx
      exact k.release (Or.inr ⟨rfl, by rw [← hxn]; exact k.numbers x.key _ t hold' (by rw [h1]; simp)⟩)

theorem split_confirmed {again : core.option.Option U64} {events newer older : List Event} {e : Event}
    (hne : ∀ n, e ≠ .confirmed n) (h : withConfirmed again events = newer ++ e :: older) :
    ∃ rest, events = rest ++ e :: older ∧ newer = withConfirmed again rest := by
  cases again with
  | none => exact ⟨newer, h, rfl⟩
  | some m =>
    rcases split_cons h with ⟨-, h1, -⟩ | ⟨rest, h1, h2⟩
    · exact absurd h1.symm (hne _)
    · exact ⟨rest, h2, h1⟩

/-! ## 3. The theorems -/

/-- **A write that may have happened is not sent again** unless somebody says so. If the same
write was sent twice, then between the two, the outcome of the first became known, or
somebody had that very one repeated, or all of its hold went by. Calls may overlap in any
way. -/
theorem never_sent_again {w : Writes} {events : List Event} {now : Nat} (h : History w events now)
    {newer between older : List Event} {key : Key} {n₁ n₂ t₁ t₂ hold₁ hold₂ : Nat}
    (he : events = newer ++ .sent key n₂ t₂ hold₂ :: (between ++ .sent key n₁ t₁ hold₁ :: older)) :
    .settled n₁ ∈ between ∨ .confirmed n₁ ∈ between ∨ t₁ + hold₁ ≤ t₂ := by
  induction h generalizing newer with
  | new _ => simp at he
  | settle _ _ ih =>
    rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, _, h2⟩
    · cases h
    · exact ih h2
  | refuse _ _ _ _ ih => exact ih he
  | @send w w' events last key' again now hold number room hh hle hb ih =>
    rcases split_cons he with ⟨-, h1, h2⟩ | ⟨rest, _, h2⟩
    · injection h1 with h1 _ h3 _
      by_contra hc
      rw [not_or, not_or] at hc
      obtain ⟨rest, h4, h5⟩ := split_confirmed (by intro n h; cases h) h2
      have hr : ¬ Released n₁ rest := by
        rintro (h | h)
        · exact hc.1 (by rw [h5]; cases again <;> simp [withConfirmed, h])
        · exact hc.2.1 (by rw [h5]; cases again <;> simp [withConfirmed, h])
      have k := (kept hh).later hle
      obtain ⟨e, hm, hk, hn, hu⟩ := k.held _ _ _ _ _ _ h4 hr (by omega)
      obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key' again now hold room
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
      have like := none_like k.one_each hp.2.1
      cases again with
      | none => exact like e hm (by rw [hk, h1])
      | some m =>
        refine like e (List.mem_filter.2 ⟨hm, ?_⟩) (by rw [hk, h1])
        simp only [bne_iff_ne, ne_eq]
        intro h
        exact hc.2.1 (by rw [h5, ← hn, h]; simp [withConfirmed])
    · obtain ⟨rest', h4, -⟩ := split_confirmed (by intro n h; cases h) h2
      exact ih h4

/-- **One yes, one repeat.** No write is repeated twice on somebody's word: a second yes
about the same one, or the same yes used again, sends nothing. -/
theorem repeated_once {w : Writes} {events : List Event} {now : Nat} (h : History w events now)
    {newer older : List Event} {n : Nat} (he : events = newer ++ .confirmed n :: older) :
    .confirmed n ∉ older := by
  induction h generalizing newer with
  | new _ => simp at he
  | settle _ _ ih =>
    rcases split_cons he with ⟨-, h, -⟩ | ⟨rest, _, h2⟩
    · cases h
    · exact ih h2
  | refuse _ _ _ _ ih => exact ih he
  | @send w w' events last key again now hold number room hh hle hb ih =>
    rcases split_cons he with ⟨-, h1, -⟩ | ⟨rest, _, h2⟩
    · cases h1
    cases again with
    | none => exact ih h2
    | some m =>
      rcases split_cons h2 with ⟨-, h3, h4⟩ | ⟨rest, _, h4⟩
      · injection h3 with h3
        obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key (.Some m) now hold room
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
        obtain ⟨e, hm, -, hn⟩ := hp.2.1
        intro hc
        exact ((kept hh).used n (by rw [h4]; exact hc)).2 e (List.mem_filter.1 hm).1 (by rw [hn, h3])
      · exact ih h4

/-- **Only a write in doubt is repeated, and only as it was.** If a write is sent as a repeat
of write `n`, then `n` was the same write, its outcome isn't known, nobody had it repeated
before, and its hold isn't over. -/
theorem repeats_what_was_meant {w w' : Writes} {events : List Event} {last : Nat} (h : History w events last)
    {key : Key} {n now hold number : U64} {room : Usize} (hle : last ≤ now.val)
    (hb : Writes.begin w key (.Some n) now hold room = ok (.Send number, w')) :
    ∃ newer older t₁ hold₁, events = newer ++ .sent key n.val t₁ hold₁ :: older ∧ .settled n.val ∉ newer ∧
      .confirmed n.val ∉ newer ∧ now.val < t₁ + hold₁ := by
  obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key (.Some n) now hold room
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
  obtain ⟨e, hm, rfl, rfl⟩ := hp.2.1
  obtain ⟨newer, older, t₁, hold₁, h1, h2, h3⟩ := ((kept h).later hle).reason e hm
  have := (List.mem_filter.1 hm).2
  simp only [decide_eq_true_eq] at this
  exact ⟨newer, older, t₁, hold₁, h1, fun h => h2 (Or.inl h), fun h => h2 (Or.inr h), by omega⟩

/-- **A yes in time is heeded.** Whoever has write `n` repeated while it is in doubt gets it
sent, unless there is no room to keep track of it. -/
theorem a_yes_is_heeded {w w' : Writes} {events newer older : List Event} {last t₁ hold₁ : Nat}
    (h : History w events last) {key : Key} {n now hold : U64} {room : Usize} {answer : Answer}
    (hle : last ≤ now.val) (he : events = newer ++ .sent key n.val t₁ hold₁ :: older)
    (hs : .settled n.val ∉ newer) (hc : .confirmed n.val ∉ newer) (hlt : now.val < t₁ + hold₁)
    (hb : Writes.begin w key (.Some n) now hold room = ok (answer, w')) :
    (∃ m, answer = .Send m) ∨ answer = .Full := by
  have k := (kept h).later hle
  obtain ⟨e, hm, hk, hn, -⟩ := k.held _ _ _ _ _ _ he (by rintro (h | h); exacts [hs h, hc h]) hlt
  obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key (.Some n) now hold room
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
  cases answer with
  | Send m => exact Or.inl ⟨m, rfl⟩
  | Full => exact Or.inr rfl
  | Gone => exact absurd hk (hp.2.2.2 e hm)
  | Held t m =>
    obtain ⟨-, -, hne, x, hx, hxk, -, hxn⟩ := hp
    have : Std.Symm (fun a b : Sent => a.key ≠ b.key) := ⟨fun _ _ h => h.symm⟩
    by_cases hxe : x = e
    · exact absurd (by rw [← hxn, hxe, UScalar.eq_of_val_eq hn]) hne
    · exact absurd (hxk.trans hk.symm) (k.one_each.forall hx hm hxe)

/-- **No two sent writes share a number**, so neither an outcome nor a yes can be taken for
one about another write. -/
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
  | @send w w' events last key' again now hold number room hh hle hb ih =>
    rcases split_cons he with ⟨-, h1, h2⟩ | ⟨rest, _, h2⟩
    · injection h1 with _ h1
      obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key' again now hold room
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
      have hm : .sent k₁ n₁ t₁ hold₁ ∈ events := by
        rw [← h2] at hm; cases again <;> simpa [withConfirmed] using hm
      have := (kept hh).numbers _ _ _ _ hm
      rw [← h1, hp.1]; exact this
    · obtain ⟨rest', h4, -⟩ := split_confirmed (by intro n h; cases h) h2
      exact ih h4

/-- **Nothing is held back without a reason.** If a write is refused as already sent, the
same write was sent before, as number `n`, its outcome isn't known, and its hold isn't over. -/
theorem held_for_a_reason {w w' : Writes} {events : List Event} {last : Nat} (h : History w events last)
    {key : Key} {again : core.option.Option U64} {now hold t n : U64} {room : Usize}
    (hb : Writes.begin w key again now hold room = ok (.Held t n, w')) :
    ∃ newer older t₁ hold₁, events = newer ++ .sent key n.val t₁ hold₁ :: older ∧ .settled n.val ∉ newer ∧
      t.val = t₁ + hold₁ ∧ now.val < t.val := by
  obtain ⟨a, w1, hb1, hp⟩ := begin_exact w key again now hold room
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (RustM.ok_injective (hb.symm.trans hb1))
  obtain ⟨-, -, -, e, hm, rfl, rfl, rfl⟩ := hp
  obtain ⟨hm, hlt⟩ := List.mem_filter.1 hm
  obtain ⟨newer, older, t₁, hold₁, h1, h2, h3⟩ := (kept h).reason e hm
  exact ⟨newer, older, t₁, hold₁, h1, fun h => h2 (Or.inl h), h3, by simpa using hlt⟩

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
theorem begin_returns (w : Writes) (key : Key) (again : core.option.Option U64) (now hold : U64) (room : Usize) :
    ∃ r, Writes.begin w key again now hold room = ok r := by
  obtain ⟨a, w', h, _⟩ := begin_exact w key again now hold room
  exact ⟨_, h⟩

theorem settle_returns (w : Writes) (n : U64) : ∃ w', Writes.settle w n = ok w' := by
  obtain ⟨w', h, _⟩ := settle_exact w n
  exact ⟨_, h⟩

end writes
