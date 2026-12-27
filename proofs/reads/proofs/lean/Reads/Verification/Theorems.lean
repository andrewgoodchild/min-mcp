import Reads.Extraction
import Common
/-! # What is proved about min-mcp's read cache

`Cache.new`, `Cache.began`, `Cache.get`, `Cache.put` and `Cache.wrote` are the functions in
`src/cache_core.rs`, translated from the Rust that min-mcp runs. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace reads

/-! ## 1. Definitions -/

abbrev Key := Array U8 32#usize

variable {T : Type}

/-- What has gone on. Reads and writes may overlap in any way: each of these is one short
step, taken one at a time. -/
inductive Event (T : Type) where
  /-- A read of `upstream` was about to go out, and was given the number `n`. -/
  | began (upstream : Usize) (n : U64)
  /-- The read `key` of `upstream`, which had the number `n`, was answered with `value` at `at_`. -/
  | answered (key : Key) (upstream : Usize) (n : U64) (value : T) (at_ : U64)
  /-- A write to `upstream` ended. -/
  | wrote (upstream : Usize)

/-- All that min-mcp can do to a cache with room for `room`, in any order. `events` is
what has gone on, the latest first. -/
inductive History (room : Usize) : Cache T → List (Event T) → Prop
  | new {c : Cache T} {n : Usize} : Cache.new T n = ok c → History room c []
  | began {c : Cache T} {events : List (Event T)} {u : Usize} {n : U64} :
      History room c events → Cache.began c u = ok n → History room c (.began u n :: events)
  | put {c c' : Cache T} {events : List (Event T)} {key : Key} {u : Usize} {n now ttl : U64} {value : T} :
      History room c events → .began u n ∈ events → Cache.put c key u n now ttl room value = ok c' →
      History room c' (.answered key u n value now :: events)
  | wrote {c c' : Cache T} {events : List (Event T)} {u : Usize} :
      History room c events → Cache.wrote c u = ok c' → History room c' (.wrote u :: events)

/-! ## 2. Steps on the way -/

abbrev list (c : Cache T) : List (Entry T) := Slice.val c.entries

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

/-- What comes after a step that went well. -/
theorem step {A B : Type} {m : RustM A} {a : A} {f : A → RustM B} (h : m = ok a) : (do let x ← m; f x) = f a := by
  rw [h]; simp only [Std.bind_ok]

theorem fresh_exact (at_ now ttl : U64) :
    ∃ r, fresh at_ now ttl = ok r ∧ (r = true ↔ now.val < at_.val ∨ now.val - at_.val < ttl.val) := by
  unfold fresh
  by_cases h : now.val < at_.val
  · exact ⟨true, ite_eq_left (by simpa [UScalar.lt_equiv] using h), by simp [h]⟩
  · obtain ⟨i, hi, hiv⟩ := u64_sub_total (a := now) (b := at_) (by omega)
    refine ⟨decide (i < ttl), ?_, ?_⟩
    · rw [ite_eq_right (by simpa [UScalar.lt_equiv] using h), hi]; simp only [Std.bind_ok]
    · rw [decide_eq_true_iff, UScalar.lt_equiv, hiv]; omega

theorem pop_none {A : Type} {v : alloc.vec.Vec A} (h : Slice.val v = []) :
    alloc.vec.Vec.pop v = ok (none, v) := by
  have hl : rust_primitives.sequence.seq_len v = ok (Slice.len v) := rfl
  unfold alloc.vec.Vec.pop
  rw [hl]; simp only [Std.bind_ok]
  exact ite_eq_right (by simp [UScalar.lt_equiv, h])

theorem pop_some {A : Type} {v : alloc.vec.Vec A} {l : List A} {x : A} (h : Slice.val v = l ++ [x]) :
    ∃ v', alloc.vec.Vec.pop v = ok (some x, v') ∧ Slice.val v' = l := by
  have hl : rust_primitives.sequence.seq_len v = ok (Slice.len v) := rfl
  have hn : (Slice.len v).val = l.length + 1 := by simp [h]
  unfold alloc.vec.Vec.pop
  rw [hl]; simp only [Std.bind_ok]
  rw [ite_eq_left (by simp [UScalar.lt_equiv, h])]
  obtain ⟨i, hi, hiv⟩ : ∃ i, Slice.len v - 1#usize = ok i ∧ i.val = l.length := by
    have hs := UScalar.sub_equiv (Slice.len v) 1#usize
    have h1 : (1#usize).val = 1 := by simp
    cases hx : Slice.len v - 1#usize with
    | ret k => rw [hx] at hs; exact ⟨k, rfl, by have := hs.2.1; omega⟩
    | vis e k => rw [hx] at hs; cases e; have := hs.2; omega
    | div => rw [hx] at hs; simp at hs
  rw [hi]; simp only [Std.bind_ok]
  have hlt : i.val < (Slice.val v).length := by rw [h, List.length_append, List.length_singleton]; omega
  obtain ⟨r, hr, hr1, hr2⟩ : ∃ r, rust_primitives.sequence.seq_remove v i = ok r ∧ r.1 = x ∧ Slice.val r.2 = l := by
    unfold rust_primitives.sequence.seq_remove
    refine ⟨_, dite_eq_left hlt, ?_, ?_⟩
    · show (Slice.val v)[i.val] = x
      simp [h, hiv]
    · show Slice.val (Slice.from _ _) = l
      simp [h, hiv]
  rw [hr]; simp only [Std.bind_ok]
  exact ⟨r.2, by rw [← hr1]; rfl, hr2⟩

/-- A loop that takes items off the end of a vector, and keeps those that `p` picks. -/
theorem loop_drain {A R : Type} {p : A → Bool} {fin : alloc.vec.Vec A → alloc.vec.Vec A → R}
    {body : alloc.vec.Vec A × alloc.vec.Vec A →
      RustM (ControlFlow (alloc.vec.Vec A × alloc.vec.Vec A) R)}
    (last : ∀ v out, Slice.val v = [] → body (v, out) = ok (done (fin out v)))
    (turn : ∀ v out l x, Slice.val v = l ++ [x] → ∃ v', Slice.val v' = l ∧
      body (v, out) = (do
        let o ← if p x then alloc.vec.Vec.push out x else ok out
        ok (cont (v', o)))) :
    ∀ (l : List A) (v out : alloc.vec.Vec A), Slice.val v = l.reverse → (Slice.val out).length + l.length ≤ Usize.max →
      ∃ r v', loop body (v, out) = ok (fin r v') ∧ Slice.val r = Slice.val out ++ l.filter p := by
  intro l
  induction l with
  | nil => intro v out h _; exact ⟨out, v, loop_done (last v out h), by simp⟩
  | cons x l ih =>
    intro v out h hs
    rw [List.length_cons] at hs
    obtain ⟨v', hv', hb⟩ := turn v out l.reverse x (by rw [h, List.reverse_cons])
    cases hp : p x with
    | false =>
      rw [hp] at hb; simp only [Bool.false_eq_true, ite_false, Std.bind_ok] at hb
      obtain ⟨r, w, hr, hrv⟩ := ih v' out hv' (by omega)
      exact ⟨r, w, by rw [loop_cont hb]; exact hr, by rw [hrv, List.filter_cons, hp]; simp⟩
    | true =>
      obtain ⟨o, ho⟩ := push_total (v := out) (x := x) (by omega)
      have hov : Slice.val o = Slice.val out ++ [x] := push_ok ho
      rw [hp] at hb; simp only [ite_true, ho, Std.bind_ok] at hb
      obtain ⟨r, w, hr, hrv⟩ := ih v' o hv' (by rw [hov, List.length_append, List.length_singleton]; omega)
      exact ⟨r, w, by rw [loop_cont hb]; exact hr, by rw [hrv, hov, List.filter_cons, hp]; simp⟩

theorem vec_len_le {A : Type} (v : alloc.vec.Vec A) : (Slice.val v).length ≤ Usize.max := Slice.property v

theorem reversed_exact (v : alloc.vec.Vec (Entry T)) : ∃ r, reversed v = ok r ∧ Slice.val r = (Slice.val v).reverse := by
  obtain ⟨out, ho, hov⟩ := new_nil (T := Entry T)
  obtain ⟨r, w, hr, hrv⟩ := loop_drain (p := fun _ => true) (fin := fun o _ => o) (body := fun (a, b) => reversed_loop.body a b)
    (by intro v out h; simp only [reversed_loop.body, pop_none h, Std.bind_ok]; rfl)
    (by
      intro v out l x h
      obtain ⟨v', h1, h2⟩ := pop_some h
      exact ⟨v', h2, by simp only [reversed_loop.body, h1, Std.bind_ok, ite_true]; rfl⟩)
    (Slice.val v).reverse v out (by simp) (by rw [hov]; have := vec_len_le v; simpa using this)
  exact ⟨r, by unfold reversed; rw [ho]; simp only [Std.bind_ok]; exact hr, by rw [hrv, hov]; simp⟩

theorem of_others_exact (v : alloc.vec.Vec (Entry T)) (u : Usize) :
    ∃ r w, of_others v u = ok (r, w) ∧ Slice.val r = (Slice.val v).reverse.filter (fun e => e.upstream != u) := by
  obtain ⟨out, ho, hov⟩ := new_nil (T := Entry T)
  obtain ⟨r, w, hr, hrv⟩ := loop_drain (p := fun e : Entry T => e.upstream != u) (fin := fun o v => (o, v)) (body := fun (a, b) => of_others_loop.body u a b)
    (by intro v out h; simp only [of_others_loop.body, pop_none h, Std.bind_ok]; rfl)
    (by
      intro v out l x h
      obtain ⟨v', h1, h2⟩ := pop_some h
      refine ⟨v', h2, ?_⟩
      simp only [of_others_loop.body, h1, Std.bind_ok]
      show (if (x.upstream != u) = true then (do
          let o ← alloc.vec.Vec.push out x
          ok (cont (v', o))) else ok (cont (v', out))) = _
      cases x.upstream != u <;> simp only [Bool.false_eq_true, ite_true, ite_false, Std.bind_ok])
    (Slice.val v).reverse v out (by simp) (by rw [hov]; have := vec_len_le v; simpa using this)
  exact ⟨r, w, by unfold of_others; rw [ho]; simp only [Std.bind_ok]; exact hr, by rw [hrv, hov]; simp⟩

/-- `good` keeps some of them, and none for `key`. -/
theorem good_exact (v : alloc.vec.Vec (Entry T)) (key : Key) (now ttl : U64) :
    ∃ r w, ∃ p : Entry T → Bool, good v key now ttl = ok (r, w) ∧ Slice.val r = (Slice.val v).reverse.filter p ∧
      ∀ e, p e = true → e.key ≠ key := by
  obtain ⟨out, ho, hov⟩ := new_nil (T := Entry T)
  choose f hf hfi using fun e : Entry T => fresh_exact e.at now ttl
  choose g hg hgi using fun e : Entry T => same_exact e.key key
  obtain ⟨r, w, hr, hrv⟩ := loop_drain (p := fun e : Entry T => f e && !g e) (fin := fun o v => (o, v)) (body := fun (a, b) => good_loop.body key now ttl a b)
    (by intro v out h; simp only [good_loop.body, pop_none h, Std.bind_ok]; rfl)
    (by
      intro v out l x h
      obtain ⟨v', h1, h2⟩ := pop_some h
      refine ⟨v', h2, ?_⟩
      simp only [good_loop.body, h1, Std.bind_ok]
      show (do
        let b ← fresh x.at now ttl
        if b = true then (do
          let b1 ← same x.key key
          if b1 = true then ok (cont (v', out)) else (do
            let o ← alloc.vec.Vec.push out x
            ok (cont (v', o)))) else ok (cont (v', out))) = _
      refine (step (hf x)).trans ?_
      have hgx := hg x
      cases hx : f x <;> cases hy : g x <;> rw [hy] at hgx <;>
        simp only [Bool.false_eq_true, ite_true, ite_false, Std.bind_ok, hgx,
          Bool.not_true, Bool.not_false, Bool.and_true, Bool.and_false])
    (Slice.val v).reverse v out (by simp) (by rw [hov]; have := vec_len_le v; simpa using this)
  refine ⟨r, w, fun e => f e && !g e, by unfold good; rw [ho]; simp only [Std.bind_ok]; exact hr, by rw [hrv, hov]; simp, ?_⟩
  intro e he e'
  have := (hgi e).2 e'
  simp [this] at he

theorem index_exact {A : Type} {v : alloc.vec.Vec A} {i : Usize} (h : i.val < (Slice.val v).length) :
    alloc.vec.Vec.Insts.CoreOpsIndexIndex.index (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT A) v i
      = ok (Slice.val v)[i.val] := by
  obtain ⟨s, hs, hsv⟩ := deref_exact v
  have h' : i.val < s.val.length := by rw [hsv]; exact h
  unfold alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
  rw [hs]; simp only [Std.bind_ok]
  have e : core.Slice.Insts.CoreOpsIndexIndex.index (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT A) s i
      = ok s.val[i.val] := by
    simp only [core.Slice.Insts.CoreOpsIndexIndex.index, core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
      rust_primitives.slice.slice_length, rust_primitives.slice.slice_index, Std.bind_ok, lt_len]
    rw [ite_eq_left h', index_total h']
    exact step (f := fun o => match o with
      | core.option.Option.Some r => ok r
      | core.option.Option.None => core.panicking.internal.panic A) (step (f := fun t => ok (core.option.Option.Some t)) rfl)
  rw [e]; simp only [hsv]

theorem index_mut_exact {v : alloc.vec.Vec U64} {i : Usize} (h : i.val < (Slice.val v).length) :
    ∃ back, alloc.vec.Vec.Insts.CoreOpsIndexIndexMut.index_mut (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT U64) v i
      = ok ((Slice.val v)[i.val], back) ∧ ∀ y, Slice.val (back y) = (Slice.val v).set i.val y := by
  obtain ⟨s, b, hs, hsv, hb⟩ : ∃ (s : Slice U64) (b : Slice U64 → alloc.vec.Vec U64),
      rust_primitives.sequence.seq_to_slice_mut v = ok (s, b) ∧ s.val = Slice.val v ∧ ∀ x, Slice.val (b x) = x.val :=
    ⟨_, _, rfl, rfl, fun _ => rfl⟩
  have h' : i.val < s.val.length := by rw [hsv]; exact h
  have hm : core.Slice.Insts.CoreOpsIndexIndexMut.index_mut (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT U64) s i
      = ok (s.val[i.val], Slice.set s i) := by
    show Slice.index_mut_usize s i = _
    unfold Slice.index_mut_usize
    rw [index_total h']; exact step rfl
  unfold alloc.vec.Vec.Insts.CoreOpsIndexIndexMut.index_mut
  rw [hs]; simp only [Std.bind_ok]
  refine ⟨fun y => b (Slice.set s i y), ?_, fun y => ?_⟩
  · show (do
      let (t, back) ← core.Slice.Insts.CoreOpsIndexIndexMut.index_mut
        (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT U64) s i
      ok (t, fun t1 => b (back t1))) = _
    refine (step hm).trans ?_
    simp only [hsv]
  · show Slice.val (b (Slice.set s i y)) = _
    rw [hb, Slice.set_val_eq, hsv]

/-- How many writes to `u` have ended, as far as the cache can count. -/
def count (c : Cache T) (u : Usize) : Nat := ((Slice.val c.writes)[u.val]?.map (·.val)).getD U64.max

theorem max64 : core.num.U64.MAX.val = U64.max := by
  simp only [core.num.U64.MAX, U64.rMax, U64.max]; simp [U64.numBits, UScalarTy.numBits]

theorem began_exact (c : Cache T) (u : Usize) : ∃ n, Cache.began c u = ok n ∧ n.val = count c u := by
  have hl : alloc.vec.Vec.len c.writes = ok (Slice.len c.writes) := rfl
  unfold Cache.began count
  rw [hl]; simp only [Std.bind_ok]
  by_cases h : u.val < (Slice.val c.writes).length
  · exact ⟨_, by rw [ite_eq_left (by simpa [UScalar.lt_equiv] using h)]; exact index_exact h, by
      rw [List.getElem?_eq_getElem h]; rfl⟩
  · exact ⟨_, ite_eq_right (by simpa [UScalar.lt_equiv] using h), by
      rw [List.getElem?_eq_none (by omega), max64]; rfl⟩

/-- All that `put` can do. -/
theorem put_exact (c : Cache T) (key : Key) (u : Usize) (n now ttl : U64) (room : Usize) (value : T)
    (hroom : (list c).length ≤ room.val) :
    ∃ c', Cache.put c key u n now ttl room value = ok c' ∧ c'.writes = c.writes ∧ (list c').length ≤ room.val ∧
      (c' = c ∧ (n.val = U64.max ∨ n.val ≠ count c u ∨ room.val = 0) ∨
        ∃ kept, list c' = kept ++ [{ key, upstream := u, «at» := now, value }] ∧ (∀ e ∈ kept, e ∈ list c ∧ e.key ≠ key) ∧
          n.val ≠ U64.max ∧ n.val = count c u) := by
  unfold Cache.put
  by_cases h1 : n = core.num.U64.MAX
  · exact ⟨c, ite_eq_left h1, rfl, hroom, Or.inl ⟨rfl, Or.inl (by rw [h1, max64])⟩⟩
  rw [ite_eq_right h1]
  have h1 : n.val ≠ U64.max := fun e => h1 (UScalar.eq_of_val_eq (by rw [e, max64]))
  obtain ⟨m, hm, hmv⟩ := began_exact c u
  rw [hm]; simp only [Std.bind_ok]
  by_cases h2 : n = m
  swap
  · exact ⟨c, ite_eq_left (by simp only [bne_iff_ne, ne_eq]; exact h2), rfl, hroom, Or.inl ⟨rfl, Or.inr (Or.inl (by
      rw [← hmv]; exact fun e => h2 (UScalar.eq_of_val_eq e)))⟩⟩
  rw [ite_eq_right (by simp only [bne_iff_ne, ne_eq, not_not]; exact h2)]
  by_cases h3 : room.val = 0
  · exact ⟨c, ite_eq_left (UScalar.eq_of_val_eq (by simpa using h3)), rfl, hroom, Or.inl ⟨rfl, Or.inr (Or.inr h3)⟩⟩
  rw [ite_eq_right (fun e => h3 (by rw [e]; simp))]
  obtain ⟨g, w, p, hg, hgv, hp⟩ := good_exact c.entries key now ttl
  have hl : alloc.vec.Vec.len g = ok (Slice.len g) := rfl
  have hglen : (Slice.val g).length ≤ room.val := by
    rw [hgv]; exact Nat.le_trans (List.length_filter_le _ _) (by simpa using hroom)
  have hgm : ∀ e ∈ Slice.val g, e ∈ list c ∧ e.key ≠ key := by
    intro e he; rw [hgv] at he
    obtain ⟨ha, hb⟩ := List.mem_filter.1 he
    exact ⟨by simpa using ha, hp e hb⟩
  obtain ⟨k, hk, hklen, hkm⟩ : ∃ k, (if Slice.len g ≥ room then (do
        let (_, kept2) ← alloc.vec.Vec.pop g
        ok kept2) else ok g) = ok k ∧ (Slice.val k).length + 1 ≤ room.val ∧ ∀ e ∈ Slice.val k, e ∈ Slice.val g := by
    by_cases h : room.val ≤ (Slice.val g).length
    · rcases List.eq_nil_or_concat (Slice.val g) with he | ⟨l, x, he⟩
      · rw [he] at h; simp at h; omega
      · rw [List.concat_eq_append] at he
        obtain ⟨v', hv, hvv⟩ := pop_some he
        refine ⟨v', (ite_eq_left (by simpa [UScalar.le_equiv] using h)).trans (step hv), ?_, ?_⟩
        · rw [he, List.length_append, List.length_singleton] at hglen; rw [hvv]; omega
        · intro e hm; rw [he]; rw [hvv] at hm; exact List.mem_append_left _ hm
    · exact ⟨g, ite_eq_right (by simpa [UScalar.le_equiv] using h), by omega, fun _ h => h⟩
  obtain ⟨r, hr, hrv⟩ := reversed_exact k
  have hrl : (Slice.val r).length = (Slice.val k).length := by rw [hrv, List.length_reverse]
  obtain ⟨o, ho⟩ := push_total (v := r) (x := ({ key, upstream := u, «at» := now, value } : Entry T))
    (by have : room.val ≤ Usize.max := by scalar_tac
        omega)
  have hov := push_ok ho
  refine ⟨{ entries := o, writes := c.writes },
    (step hg).trans ((step hl).trans ((step hk).trans ((step hr).trans (step ho)))), rfl, ?_, Or.inr ⟨Slice.val r, hov, ?_, h1, by rw [← hmv, h2]⟩⟩
  · show (Slice.val o).length ≤ _
    rw [hov, List.length_append, List.length_singleton]; omega
  · intro e he
    rw [hrv] at he
    exact hgm e (hkm e (List.mem_reverse.1 he))

theorem wrote_exact (c : Cache T) (u : Usize) :
    ∃ c', Cache.wrote c u = ok c' ∧ list c' = (list c).filter (fun e => e.upstream != u) ∧
      (∀ x, x ≠ u → count c' x = count c x) ∧ (count c u < count c' u ∨ count c' u = U64.max) ∧
      count c u ≤ count c' u := by
  have hl : alloc.vec.Vec.len c.writes = ok (Slice.len c.writes) := rfl
  obtain ⟨a, w', ha, hav⟩ := of_others_exact c.entries u
  obtain ⟨b, hb, hbv⟩ := reversed_exact a
  have hlist : Slice.val b = (list c).filter (fun e => e.upstream != u) := by
    rw [hbv, hav, ← List.filter_reverse, List.reverse_reverse]
  have finish : ∀ w : alloc.vec.Vec U64, (do
      let (v1, _) ← of_others c.entries u
      let v2 ← reversed v1
      ok ({ entries := v2, writes := w } : Cache T)) = ok { entries := b, writes := w } := by
    intro w
    exact (step ha).trans (step hb)
  unfold Cache.wrote
  rw [hl]; simp only [Std.bind_ok]
  by_cases h : u.val < (Slice.val c.writes).length
  · rw [ite_eq_left (by simpa [UScalar.lt_equiv] using h), index_exact h]; simp only [Std.bind_ok]
    have hcu : count c u = ((Slice.val c.writes)[u.val]).val := by
      unfold count; rw [List.getElem?_eq_getElem h]; rfl
    have hmax : ((Slice.val c.writes)[u.val]).val ≤ U64.max := by scalar_tac
    by_cases h1 : ((Slice.val c.writes)[u.val]).val < U64.max
    · obtain ⟨back, hbk, hbs⟩ := index_mut_exact h
      obtain ⟨m, hm, hmv⟩ := u64_add_total (a := (Slice.val c.writes)[u.val]) (b := 1#u64)
        (by rw [show (1#u64).val = 1 from rfl]; omega)
      have hmv : m.val = ((Slice.val c.writes)[u.val]).val + 1 := hmv
      rw [ite_eq_left (by rw [UScalar.lt_equiv, max64]; exact h1)]
      have hc' : ∀ x : Usize, count ({ entries := b, writes := back m } : Cache T) x =
          if x = u then m.val else count c x := by
        intro x
        unfold count
        simp only [hbs]
        by_cases hx : x = u
        · rw [ite_eq_left hx, hx, List.getElem?_set_self h]; rfl
        · rw [ite_eq_right hx, List.getElem?_set_ne (fun e => hx (UScalar.eq_of_val_eq e.symm))]
      refine ⟨{ entries := b, writes := back m }, (step ((step hbk).trans (step hm))).trans (finish _), hlist, fun x hx => by rw [hc', ite_eq_right hx], ?_, ?_⟩
      · left; rw [hc', ite_eq_left rfl, hcu]; omega
      · rw [hc', ite_eq_left rfl, hcu]; omega
    · rw [ite_eq_right (by rw [UScalar.lt_equiv, max64]; exact h1)]; simp only [Std.bind_ok]
      exact ⟨_, finish _, hlist, fun _ _ => rfl, Or.inr (by show count c u = _; omega), Nat.le_refl _⟩
  · rw [ite_eq_right (by simpa [UScalar.lt_equiv] using h)]; simp only [Std.bind_ok]
    refine ⟨_, finish _, hlist, fun _ _ => rfl, Or.inr ?_, Nat.le_refl _⟩
    show count c u = _
    unfold count; rw [List.getElem?_eq_none (by omega)]; rfl

theorem new_entries {c : Cache T} {n : Usize} (h : Cache.new T n = ok c) : list c = [] := by
  unfold Cache.new at h
  obtain ⟨a, -, h⟩ := bind_eq_ok.1 h
  obtain ⟨b, -, h⟩ := bind_eq_ok.1 h
  obtain ⟨v, hv, h⟩ := bind_eq_ok.1 h
  obtain ⟨v', hv', hn⟩ := new_nil (T := Entry T)
  rw [← RustM.ok_injective h]
  show Slice.val v = []
  rw [RustM.ok_injective (hv.symm.trans hv'), hn]

theorem get_exact (c : Cache T) (key : Key) (now ttl : U64) :
    ∃ o, Cache.get c key now ttl = ok o ∧
      (∀ v, o = some v → ∃ e ∈ list c, e.key = key ∧ e.value = v ∧ (now.val < e.at.val ∨ now.val - e.at.val < ttl.val)) ∧
      (o = none → ∀ e ∈ list c, e.key = key → ¬ (now.val < e.at.val ∨ now.val - e.at.val < ttl.val)) := by
  suffices ∀ (n : Nat) (i : Usize), (list c).length - i.val = n → ∃ o, Cache.get_loop c key now ttl i = ok o ∧
      (∀ v, o = some v → ∃ e ∈ list c, e.key = key ∧ e.value = v ∧ (now.val < e.at.val ∨ now.val - e.at.val < ttl.val)) ∧
      (o = none → ∀ e ∈ (list c).drop i.val, e.key = key → ¬ (now.val < e.at.val ∨ now.val - e.at.val < ttl.val)) by
    simpa using this _ 0#usize rfl
  have hl : alloc.vec.Vec.len c.entries = ok (Slice.len c.entries) := rfl
  intro n
  induction n with
  | zero =>
    intro i hn
    refine ⟨none, loop_done ?_, by simp, ?_⟩
    · simp only [Cache.get_loop.body, hl, Std.bind_ok]
      exact ite_eq_right (by have : (Slice.len c.entries).val = (list c).length := by simp
                             rw [UScalar.lt_equiv]; omega)
    · intro _ e he; rw [List.drop_eq_nil_of_le (by omega)] at he; cases he
  | succ n ih =>
    intro i hn
    have hlt : i.val < (list c).length := by omega
    obtain ⟨j, hj, hjv⟩ := succ_total hlt (vec_len_le c.entries)
    obtain ⟨g, hg, hgi⟩ := same_exact (list c)[i.val].key key
    obtain ⟨f, hf, hfi⟩ := fresh_exact (list c)[i.val].at now ttl
    have hb : Cache.get_loop.body c key now ttl i =
        if g = true ∧ f = true then ok (done (some (list c)[i.val].value)) else ok (cont j) := by
      simp only [Cache.get_loop.body, hl, Std.bind_ok]
      rw [ite_eq_left (by have : (Slice.len c.entries).val = (list c).length := by simp
                          rw [UScalar.lt_equiv]; omega), index_exact hlt]
      simp only [Std.bind_ok, hg, hf, hj]
      cases g <;> cases f <;> simp
    by_cases h : g = true ∧ f = true
    · rw [ite_eq_left h] at hb
      refine ⟨some _, loop_done hb, ?_, by simp⟩
      intro v hv
      exact ⟨_, List.getElem_mem hlt, hgi.1 h.1, Option.some.inj hv, hfi.1 h.2⟩
    · rw [ite_eq_right h] at hb
      obtain ⟨o, ho, h1, h2⟩ := ih j (by omega)
      refine ⟨o, by unfold Cache.get_loop; rw [loop_cont hb]; exact ho, h1, ?_⟩
      intro hnone e he hk hgood
      rw [List.drop_eq_getElem_cons hlt, List.mem_cons] at he
      rcases he with he | he
      · subst he; exact h ⟨hgi.2 hk, hfi.2 hgood⟩
      · exact h2 hnone e (by rw [hjv]; exact he) hk hgood

theorem split_cons {A : Type} {x e : A} {events newer older : List A} (h : x :: events = newer ++ e :: older) :
    (newer = [] ∧ x = e ∧ events = older) ∨ ∃ rest, newer = x :: rest ∧ events = rest ++ e :: older := by
  cases newer with
  | nil => obtain ⟨h1, h2⟩ := List.cons.inj h; exact Or.inl ⟨rfl, h1, h2⟩
  | cons y rest => obtain ⟨h1, h2⟩ := List.cons.inj h; exact Or.inr ⟨rest, by rw [h1], h2⟩

/-- What the cache holds, and why. -/
structure Sound (room : Usize) (c : Cache T) (events : List (Event T)) : Prop where
  size : (list c).length ≤ room.val
  counted : ∀ a b u n, events = a ++ .began u n :: b → .wrote u ∈ a → n.val < count c u ∨ count c u = U64.max
  below : ∀ u n, .began u n ∈ events → n.val ≤ count c u
  held : ∀ e ∈ list c, ∃ a b n, events = a ++ .began e.upstream n :: b ∧
    .answered e.key e.upstream n e.value e.at ∈ a ∧ .wrote e.upstream ∉ a

theorem sound {room : Usize} {c : Cache T} {events : List (Event T)} (h : History room c events) :
    Sound room c events := by
  induction h with
  | new h => exact ⟨by rw [new_entries h]; simp, by simp, by simp, by rw [new_entries h]; simp⟩
  | @began c events u n _ hb ih =>
    obtain ⟨n', hn, hnv⟩ := began_exact c u
    obtain rfl := RustM.ok_injective (hb.symm.trans hn)
    refine ⟨ih.size, ?_, ?_, ?_⟩
    · intro a b u' m he hw
      rcases split_cons he with ⟨rfl, -, -⟩ | ⟨rest, rfl, h2⟩
      · cases hw
      · rcases List.mem_cons.1 hw with hw | hw
        · cases hw
        · exact ih.counted _ _ _ _ h2 hw
    · intro u' m hm
      rcases List.mem_cons.1 hm with hm | hm
      · injection hm with h1 h2; rw [h1, h2, hnv]
      · exact ih.below _ _ hm
    · intro e he
      obtain ⟨a, b, m, h1, h2, h3⟩ := ih.held e he
      exact ⟨_ :: a, b, m, by rw [h1]; rfl, List.mem_cons_of_mem _ h2, by simp [h3]⟩
  | @put c c' events key u n now ttl value _ hbegan hp ih =>
    obtain ⟨c1, h1, h2, h3, h4⟩ := put_exact c key u n now ttl room value ih.size
    obtain rfl := RustM.ok_injective (hp.symm.trans h1)
    have hcount : ∀ x, count c' x = count c x := by intro x; unfold count; rw [h2]
    refine ⟨h3, ?_, ?_, ?_⟩
    · intro a b u' m he hw
      rw [hcount]
      rcases split_cons he with ⟨rfl, -, -⟩ | ⟨rest, rfl, h5⟩
      · cases hw
      · rcases List.mem_cons.1 hw with hw | hw
        · cases hw
        · exact ih.counted _ _ _ _ h5 hw
    · intro u' m hm
      rw [hcount]
      rcases List.mem_cons.1 hm with hm | hm
      · cases hm
      · exact ih.below _ _ hm
    · have old : ∀ e ∈ list c, ∃ a b m, (.answered key u n value now :: events : List (Event T)) =
          a ++ .began e.upstream m :: b ∧ .answered e.key e.upstream m e.value e.at ∈ a ∧ .wrote e.upstream ∉ a := by
        intro e he
        obtain ⟨a, b, m, h5, h6, h7⟩ := ih.held e he
        exact ⟨_ :: a, b, m, by rw [h5]; rfl, List.mem_cons_of_mem _ h6, by simp [h7]⟩
      rcases h4 with ⟨rfl, -⟩ | ⟨kept, h5, h6, h7, h8⟩
      · exact old
      · intro e he
        rw [h5, List.mem_append, List.mem_singleton] at he
        rcases he with he | rfl
        · exact old e (h6 e he).1
        · obtain ⟨a, b, h9⟩ := List.append_of_mem hbegan
          refine ⟨_ :: a, b, n, by rw [h9]; rfl, List.mem_cons_self, ?_⟩
          intro hw
          rcases List.mem_cons.1 hw with hw | hw
          · cases hw
          · rcases ih.counted _ _ _ _ h9 hw with h | h <;> omega
  | @wrote c c' events u _ hw ih =>
    obtain ⟨c1, h1, h2, h3, h4, h5⟩ := wrote_exact c u
    obtain rfl := RustM.ok_injective (hw.symm.trans h1)
    refine ⟨by rw [h2]; exact Nat.le_trans (List.length_filter_le _ _) ih.size, ?_, ?_, ?_⟩
    · intro a b u' m he hm
      rcases split_cons he with ⟨rfl, -, -⟩ | ⟨rest, rfl, h6⟩
      · cases hm
      · by_cases hu : u' = u
        · subst hu
          have := ih.below u' m (by rw [h6]; simp)
          rcases h4 with h | h
          · left; omega
          · right; exact h
        · rw [h3 u' hu]
          rcases List.mem_cons.1 hm with hm | hm
          · injection hm with hm; exact absurd hm hu
          · exact ih.counted _ _ _ _ h6 hm
    · intro u' m hm
      rcases List.mem_cons.1 hm with hm | hm
      · cases hm
      · have := ih.below _ _ hm
        by_cases hu : u' = u
        · subst hu; omega
        · rw [h3 u' hu]; exact this
    · intro e he
      rw [h2] at he
      obtain ⟨he, hne⟩ := List.mem_filter.1 he
      have hne : e.upstream ≠ u := by simpa using hne
      obtain ⟨a, b, m, h6, h7, h8⟩ := ih.held e he
      refine ⟨_ :: a, b, m, by rw [h6]; rfl, List.mem_cons_of_mem _ h7, ?_⟩
      intro hm
      rcases List.mem_cons.1 hm with hm | hm
      · injection hm with hm; exact hne hm
      · exact h8 hm

/-! ## 3. The theorems -/

/-- **What the cache gives is no older than the last write.** It is the answer to that same
read, by a call that went out after the last write to its upstream had ended, and it was
answered less than `ttl` ago. -/
theorem served_is_current {room : Usize} {c : Cache T} {events : List (Event T)} (h : History room c events)
    {key : Key} {now ttl : U64} {value : T} (hg : Cache.get c key now ttl = ok (some value)) :
    ∃ a b u n t, events = a ++ .began u n :: b ∧ .answered key u n value t ∈ a ∧ .wrote u ∉ a ∧
      (now.val < t.val ∨ now.val - t.val < ttl.val) := by
  obtain ⟨o, ho, h1, -⟩ := get_exact c key now ttl
  obtain rfl := RustM.ok_injective (hg.symm.trans ho)
  obtain ⟨e, he, rfl, rfl, hf⟩ := h1 _ rfl
  obtain ⟨a, b, n, h2, h3, h4⟩ := (sound h).held e he
  exact ⟨a, b, e.upstream, n, e.at, h2, h3, h4, hf⟩

/-- **What it can keep, it gives back**: an answer is there until its time is up, if no
write ended while the read was out. -/
theorem what_is_kept_is_served {c c' : Cache T} {key : Key} {u room : Usize} {n t ttl now : U64} {value : T}
    (hs : (list c).length ≤ room.val) (hr : 0 < room.val) (hb : Cache.began c u = ok n) (hn : n.val ≠ U64.max)
    (hp : Cache.put c key u n t ttl room value = ok c') (hf : now.val - t.val < ttl.val) :
    Cache.get c' key now ttl = ok (some value) := by
  obtain ⟨n', hn', hnv⟩ := began_exact c u
  obtain rfl := RustM.ok_injective (hb.symm.trans hn')
  obtain ⟨c1, h1, -, -, h4⟩ := put_exact c key u n t ttl room value hs
  obtain rfl := RustM.ok_injective (hp.symm.trans h1)
  rcases h4 with ⟨-, h | h | h⟩ | ⟨kept, h5, h6, -, -⟩
  · exact absurd h hn
  · exact absurd hnv h
  · omega
  · obtain ⟨o, ho, h7, h8⟩ := get_exact c' key now ttl
    cases o with
    | none => exact absurd (Or.inr hf) (h8 rfl { key, upstream := u, «at» := t, value } (by rw [h5]; simp) rfl)
    | some v =>
      obtain ⟨e, he, hk, hv, -⟩ := h7 v rfl
      rw [h5, List.mem_append, List.mem_singleton] at he
      rcases he with he | rfl
      · exact absurd hk (h6 e he).2
      · rw [ho, ← hv]

/-- It never holds more than it has room for. -/
theorem never_over_room {room : Usize} {c : Cache T} {events : List (Event T)} (h : History room c events) :
    (list c).length ≤ room.val := (sound h).size

/-- They always answer: no panic, no endless loop. -/
theorem get_returns (c : Cache T) (key : Key) (now ttl : U64) : ∃ o, Cache.get c key now ttl = ok o := by
  obtain ⟨o, h, _⟩ := get_exact c key now ttl; exact ⟨o, h⟩

theorem put_returns {room : Usize} {c : Cache T} {events : List (Event T)} (h : History room c events)
    (key : Key) (u : Usize) (n now ttl : U64) (value : T) : ∃ c', Cache.put c key u n now ttl room value = ok c' := by
  obtain ⟨c', h, _⟩ := put_exact c key u n now ttl room value (sound h).size; exact ⟨c', h⟩

theorem wrote_returns (c : Cache T) (u : Usize) : ∃ c', Cache.wrote c u = ok c' := by
  obtain ⟨c', h, _⟩ := wrote_exact c u; exact ⟨c', h⟩

end reads
