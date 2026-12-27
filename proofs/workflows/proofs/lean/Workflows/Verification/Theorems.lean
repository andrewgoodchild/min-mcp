import Workflows.Extraction
import Common
/-! # What is proved about min-mcp's composites

`Run.new`, `Run.next`, `Run.report` and `Run.run_again` are the functions in
`src/workflow_core.rs`, translated from the Rust that min-mcp runs.

`can_always_finish`, `finishes_cleanly` and `no_dead_steps` are the three parts of
*soundness* of a workflow net (van der Aalst, van Hee, ter Hofstede and others, "Soundness of
workflow nets: classification, decidability, and analysis"), for a net that is a straight
line. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace workflows

/-! ## 1. Definitions -/

/-- A call that was made: of which step, and what came of it. -/
abbrev Call := Nat × Outcome

/-- A run of the composite `steps`, with any outcomes at all. `calls` are the calls made,
the latest first. Only a call that `Run.next` asks for is made, and each is reported. -/
inductive History (steps : alloc.vec.Vec Step) : Run → List Call → Prop
  | new {r : Run} : Run.new steps = ok r → History steps r []
  | call {r r' : Run} {calls : List Call} {i : Usize} {o : Outcome} :
      History steps r calls → Run.next r = ok (.Call i) → Run.report r o = ok r' →
      History steps r' ((i.val, o) :: calls)

/-- The steps, as a list. -/
abbrev list (steps : alloc.vec.Vec Step) : List Step := Slice.val steps

/-- One call for each step, and one more for each retry it allows. -/
def budget (l : List Step) : Nat := (l.map fun s => 1 + s.retries.val).sum

def writes (steps : alloc.vec.Vec Step) (i : Nat) : Prop := ∃ s, (list steps)[i]? = some s ∧ s.writes = true

def isDone : Outcome → Bool
  | .Done => true
  | _ => false

/-- The steps that were done, the latest first. -/
def done (calls : List Call) : List Nat := (calls.filter fun c => isDone c.2).map (·.1)

/-- The steps before `n`, the last first. -/
def upTo (n : Nat) : List Nat := (List.range n).reverse

/-! ## 2. Steps on the way -/

theorem upTo_succ (n : Nat) : upTo (n + 1) = n :: upTo n := by simp [upTo, List.range_succ]

theorem next_exact (r : Run) : ∃ n, Run.next r = ok n ∧
    (∀ i, n = .Call i ↔ r.stopped = false ∧ r.step.val < (list r.steps).length ∧ i = r.step) ∧
    (n = .Finished ↔ r.stopped = false ∧ (list r.steps).length ≤ r.step.val) ∧
    (∀ i, n = .Stopped i ↔ r.stopped = true ∧ i = r.step) := by
  have hl : alloc.vec.Vec.len r.steps = ok (Slice.len r.steps) := rfl
  have hn : (Slice.len r.steps).val = (list r.steps).length := by simp
  unfold Run.next
  cases hs : r.stopped with
  | true =>
    refine ⟨_, ite_eq_left rfl, ?_, ?_, ?_⟩ <;> simp [eq_comm]
  | false =>
    rw [ite_eq_right (by simp), hl]; simp only [Std.bind_ok]
    by_cases h : r.step.val < (list r.steps).length
    · refine ⟨_, ite_eq_left (by rw [UScalar.lt_equiv]; omega), ?_, ?_, ?_⟩
      · intro i; simp only [Next.Call.injEq, true_and, h]; exact eq_comm
      · simp only [reduceCtorEq, true_and, false_iff]; omega
      · simp
    · refine ⟨_, ite_eq_right (by rw [UScalar.lt_equiv]; omega), ?_, ?_, ?_⟩
      · intro i; simp only [reduceCtorEq, h, false_and, and_false]
      · simp only [true_and, true_iff]; omega
      · simp

/-- What a report does to a run that isn't over. -/
def After (r : Run) (s : Step) : Outcome → Run → Prop
  | .Done, r' => r'.step.val = r.step.val + 1 ∧ r'.again.val = 0 ∧ r'.stopped = false ∧
      r'.wrote = (r.wrote || s.writes) ∧ r'.lost = r.lost
  | .Failed, r' => r'.step = r.step ∧ r'.stopped = true ∧ r'.wrote = r.wrote ∧ r'.lost = r.lost
  | .Lost, r' => r'.step = r.step ∧ r'.wrote = r.wrote ∧ r'.lost = (r.lost || s.writes) ∧
      (r'.stopped = true ∨ s.writes = false ∧ r'.stopped = false ∧ r'.again.val = r.again.val + 1 ∧
        r.again.val < s.retries.val)

theorem report_exact (r : Run) (o : Outcome) (hs : r.stopped = false) (h : r.step.val < (list r.steps).length) :
    ∃ r', Run.report r o = ok r' ∧ r'.steps = r.steps ∧ After r (list r.steps)[r.step.val] o r' := by
  have hl : alloc.vec.Vec.len r.steps = ok (Slice.len r.steps) := rfl
  have hn : (Slice.len r.steps).val = (list r.steps).length := by simp
  have key : ∀ {r' : Run}, ((do
      let s ← alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
        (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT Step) r.steps r.step
      match o with
      | Outcome.Done =>
        let b ← if s.writes then ok true else ok r.wrote
        let i1 ← r.step + 1#usize
        ok { r with step := i1, again := 0#u32, wrote := b }
      | Outcome.Failed => ok { r with stopped := true }
      | Outcome.Lost =>
        if s.writes then ok { r with stopped := true, lost := true }
        else if r.again < s.retries then (do
          let i1 ← r.again + 1#u32
          ok { r with again := i1 }) else ok { r with stopped := true }) : RustM Run) = ok r' → Run.report r o = ok r' := by
    intro r' h1
    unfold Run.report
    rw [ite_eq_right (by simp [hs] : ¬ r.stopped = true), hl]; simp only [Std.bind_ok]
    rw [ite_eq_right (by simp only [ge_iff_le, UScalar.le_equiv]; omega)]
    exact h1
  have hi := index_exact h
  generalize hx : (list r.steps)[r.step.val] = s at *
  cases o with
  | Done =>
    obtain ⟨j, hj, hjv⟩ := succ_total h (vec_len_le r.steps)
    refine ⟨{ r with step := j, again := 0#u32, wrote := r.wrote || s.writes }, key ((step hi).trans ?_), rfl,
      hjv, by simp, hs, rfl, rfl⟩
    cases hw : s.writes with
    | true => exact (step (ite_eq_left rfl)).trans ((step hj).trans (by simp))
    | false => exact (step (ite_eq_right (by simp))).trans ((step hj).trans (by simp))
  | Failed => exact ⟨_, key (step hi), rfl, rfl, rfl, rfl, rfl⟩
  | Lost =>
    cases hw : s.writes with
    | true =>
      exact ⟨_, key ((step hi).trans (ite_eq_left hw)), rfl, rfl, rfl, by simp [hw], Or.inl rfl⟩
    | false =>
      by_cases ha : r.again.val < s.retries.val
      · obtain ⟨j, hj, hjv⟩ : ∃ j, r.again + 1#u32 = ok j ∧ j.val = r.again.val + 1 := by
          have := UScalar.add_equiv r.again 1#u32
          have hb : s.retries.val ≤ U32.max := by scalar_tac
          cases hy : r.again + 1#u32 with
          | ret j => rw [hy] at this; exact ⟨j, rfl, by simpa using this.2.1⟩
          | vis e k => rw [hy] at this; cases e; simp [UScalar.inBounds] at this; scalar_tac
          | div => rw [hy] at this; simp at this
        exact ⟨{ r with again := j }, key ((step hi).trans ((ite_eq_right (by simp [hw])).trans
          ((ite_eq_left (by rw [UScalar.lt_equiv]; exact ha)).trans (step hj)))), rfl, rfl, rfl, by simp [hw],
          Or.inr ⟨hw, hs, hjv, ha⟩⟩
      · exact ⟨_, key ((step hi).trans ((ite_eq_right (by simp [hw])).trans
          (ite_eq_right (by rw [UScalar.lt_equiv]; exact ha)))), rfl, rfl, rfl, by simp [hw], Or.inl rfl⟩

/-- What a run knows, and why. -/
structure Sound (steps : alloc.vec.Vec Step) (r : Run) (calls : List Call) : Prop where
  steps_eq : r.steps = steps
  le : r.step.val ≤ (list steps).length
  within : r.stopped = true → r.step.val < (list steps).length
  dones : done calls = upTo r.step.val
  wrote : r.wrote = true ↔ ∃ c ∈ calls, c.2 = .Done ∧ writes steps c.1
  lost : r.lost = true ↔ ∃ c ∈ calls, c.2 = .Lost ∧ writes steps c.1
  spent : calls.length ≤ budget (list steps)
  live : r.stopped = false → calls.length + budget ((list steps).drop r.step.val) ≤ budget (list steps) + r.again.val ∧
    ∀ s, (list steps)[r.step.val]? = some s → r.again.val ≤ s.retries.val
  once : ∀ j, writes steps j → (calls.filter fun c => c.1 == j).length ≤ 1
  unsent : ∀ j, writes steps j → r.stopped = false → r.step.val ≤ j → ∀ c ∈ calls, c.1 ≠ j

theorem budget_drop {l : List Step} {i : Nat} (h : i < l.length) :
    budget (l.drop i) = 1 + l[i].retries.val + budget (l.drop (i + 1)) := by
  rw [List.drop_eq_getElem_cons h]; simp only [budget, List.map_cons, List.sum_cons]

theorem call_inv {steps : alloc.vec.Vec Step} {r' : Run} {c : Call} {calls : List Call}
    (h : History steps r' (c :: calls)) :
    ∃ r i, History steps r calls ∧ Run.next r = ok (.Call i) ∧ c.1 = i.val ∧ Run.report r c.2 = ok r' := by
  cases h with
  | call h1 h2 h3 => exact ⟨_, _, h1, h2, rfl, h3⟩

theorem next_call {r : Run} {i : Usize} (h : Run.next r = ok (.Call i)) :
    r.stopped = false ∧ r.step.val < (list r.steps).length ∧ i = r.step := by
  obtain ⟨n, hn, h1, -, -⟩ := next_exact r
  exact (h1 i).1 (RustM.ok_injective (hn.symm.trans h))

theorem sound {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls) :
    Sound steps r calls := by
  induction h with
  | new h =>
    obtain rfl := RustM.ok_injective h
    exact ⟨rfl, by simp, by simp, by simp [done, upTo], by simp, by simp, by simp, by simp, by simp, by simp⟩
  | @call r r' calls i o _ hn hr ih =>
    obtain ⟨hs, hlt, rfl⟩ := next_call hn
    obtain ⟨r1, h1, h2, h3⟩ := report_exact r o hs hlt
    obtain rfl := RustM.ok_injective (hr.symm.trans h1)
    have hst := ih.steps_eq
    subst hst
    obtain ⟨hb1, hb2⟩ := ih.live hs
    have hget : (list r.steps)[r.step.val]? = some (list r.steps)[r.step.val] := List.getElem?_eq_getElem hlt
    have hb2 := hb2 _ hget
    have hd := budget_drop hlt
    rw [hd] at hb1
    have hw : writes r.steps r.step.val ↔ (list r.steps)[r.step.val].writes = true :=
      ⟨fun ⟨s, h4, h5⟩ => by rw [hget] at h4; rw [Option.some.inj h4]; exact h5, fun h => ⟨_, hget, h⟩⟩
    generalize (list r.steps)[r.step.val] = s at *
    have honce : ∀ j, writes r.steps j → (((r.step.val, o) :: calls).filter fun c => c.1 == j).length ≤ 1 := by
      intro j hj
      by_cases he : r.step.val = j
      · have : calls.filter (fun c => c.1 == j) = [] := by
          rw [List.filter_eq_nil_iff]
          intro c hc; simpa using ih.unsent j hj hs (by omega) c hc
        rw [List.filter_cons, this]; split <;> simp
      · rw [List.filter_cons, ite_eq_right (by simpa using he)]; exact ih.once j hj
    cases o with
    | Done =>
      obtain ⟨a1, a2, a3, a4, a5⟩ := h3
      refine ⟨h2, by omega, by simp [a3], ?_, ?_, ?_, by simp only [List.length_cons]; omega, ?_, honce, ?_⟩
      · rw [a1, upTo_succ, ← ih.dones]; rfl
      · rw [a4, Bool.or_eq_true, ih.wrote, ← hw]
        simp only [List.mem_cons, exists_eq_or_imp, true_and]
        exact or_comm
      · rw [a5, ih.lost]; simp only [List.mem_cons, exists_eq_or_imp, reduceCtorEq, false_and, false_or]
      · intro _
        rw [a1, a2]
        exact ⟨by simp only [List.length_cons]; omega, fun _ _ => Nat.zero_le _⟩
      · intro j hj _ hle c hc
        rcases List.mem_cons.1 hc with rfl | hc
        · show r.step.val ≠ j; omega
        · exact ih.unsent j hj hs (by omega) c hc
    | Failed =>
      obtain ⟨a1, a2, a3, a4⟩ := h3
      refine ⟨h2, by rw [a1]; omega, fun _ => by rw [a1]; exact hlt, by rw [a1, ← ih.dones]; rfl, ?_, ?_,
        by simp only [List.length_cons]; omega, by simp [a2], honce, by simp [a2]⟩
      · rw [a3, ih.wrote]; simp only [List.mem_cons, exists_eq_or_imp, reduceCtorEq, false_and, false_or]
      · rw [a4, ih.lost]; simp only [List.mem_cons, exists_eq_or_imp, reduceCtorEq, false_and, false_or]
    | Lost =>
      obtain ⟨a1, a2, a3, a4⟩ := h3
      refine ⟨h2, by rw [a1]; omega, fun _ => by rw [a1]; exact hlt, by rw [a1, ← ih.dones]; rfl, ?_, ?_,
        by simp only [List.length_cons]; omega, ?_, honce, ?_⟩
      · rw [a2, ih.wrote]; simp only [List.mem_cons, exists_eq_or_imp, reduceCtorEq, false_and, false_or]
      · rw [a3, Bool.or_eq_true, ih.lost, ← hw]
        simp only [List.mem_cons, exists_eq_or_imp, true_and]
        exact or_comm
      · intro hst
        rcases a4 with a4 | ⟨-, -, a5, a6⟩
        · simp [a4] at hst
        · rw [a1, a5]
          refine ⟨by rw [hd]; simp only [List.length_cons]; omega, ?_⟩
          intro x hx
          rw [hget] at hx; rw [← Option.some.inj hx]; omega
      · intro j hj hst hle c hc
        rcases a4 with a4 | ⟨a4, -, -, -⟩
        · simp [a4] at hst
        · rcases List.mem_cons.1 hc with rfl | hc
          · intro he
            have he : r.step.val = j := he
            rw [← he, hw, a4] at hj; cases hj
          · exact ih.unsent j hj hs (by rw [← a1]; exact hle) c hc

theorem tail {steps : alloc.vec.Vec Step} {older : List Call} : ∀ {newer : List Call} {r : Run},
    History steps r (newer ++ older) → ∃ r0, History steps r0 older
  | [], _, h => ⟨_, h⟩
  | _ :: _, _, h => by obtain ⟨_, _, h1, _⟩ := call_inv h; exact tail h1

/-- Steps that all go well. -/
theorem go_on {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls)
    (hs : r.stopped = false) : ∀ k, r.step.val + k ≤ (list steps).length →
      ∃ r' more, History steps r' (more ++ calls) ∧ r'.stopped = false ∧ r'.step.val = r.step.val + k := by
  intro k
  induction k with
  | zero => intro _; exact ⟨r, [], h, hs, rfl⟩
  | succ k ih =>
    intro hk
    obtain ⟨r1, more, h1, h2, h3⟩ := ih (by omega)
    have hst := (sound h1).steps_eq
    have hlt : r1.step.val < (list r1.steps).length := by rw [hst]; omega
    obtain ⟨n, hn, h4, -, -⟩ := next_exact r1
    obtain rfl := (h4 r1.step).2 ⟨h2, hlt, rfl⟩
    obtain ⟨r2, h5, -, h6, -, h7, -⟩ := report_exact r1 .Done h2 hlt
    exact ⟨r2, _ :: more, .call h1 hn h5, h7, by omega⟩

theorem next_finished {r : Run} (h : Run.next r = ok .Finished) :
    r.stopped = false ∧ (list r.steps).length ≤ r.step.val := by
  obtain ⟨n, hn, -, h1, -⟩ := next_exact r
  exact h1.1 (RustM.ok_injective (hn.symm.trans h))

/-! ## 3. The theorems -/

/-- **Every run ends**: whatever the upstreams answer, it makes at most one call for each
step, and one more for each retry it allows. -/
theorem every_run_ends {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls) :
    calls.length ≤ budget (list steps) := (sound h).spent

/-- **It can always finish**: wherever a run has got to, unless it has stopped, there are
answers that take it to the end. -/
theorem can_always_finish {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls)
    (hs : ∀ i, Run.next r ≠ ok (.Stopped i)) :
    ∃ r' more, History steps r' (more ++ calls) ∧ Run.next r' = ok .Finished := by
  have hst : r.stopped = false := by
    obtain ⟨n, hn, -, -, h1⟩ := next_exact r
    cases hx : r.stopped with
    | false => rfl
    | true => exact absurd (hn.trans (by rw [(h1 r.step).2 ⟨hx, rfl⟩])) (hs r.step)
  obtain ⟨r', more, h1, h2, h3⟩ := go_on h hst ((list steps).length - r.step.val) (by have := (sound h).le; omega)
  refine ⟨r', more, h1, ?_⟩
  obtain ⟨n, hn, -, h4, -⟩ := next_exact r'
  rw [hn, h4.2 ⟨h2, by rw [(sound h1).steps_eq]; have := (sound h).le; omega⟩]

/-- **It finishes cleanly**: when it says it has, every step is done, each once and in order,
and no write is in doubt. -/
theorem finishes_cleanly {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls)
    (hf : Run.next r = ok .Finished) :
    done calls = upTo (list steps).length ∧ ∀ c ∈ calls, writes steps c.1 → c.2 = .Done := by
  obtain ⟨h1, h2⟩ := next_finished hf
  have s := sound h
  rw [s.steps_eq] at h2
  have he : r.step.val = (list steps).length := by have := s.le; omega
  refine ⟨by rw [s.dones, he], ?_⟩
  intro c hc hw
  have hd : c.1 ∈ done calls := by
    obtain ⟨x, hx, -⟩ := hw
    rw [s.dones, he]; simp only [upTo, List.mem_reverse, List.mem_range]
    exact (List.getElem?_eq_some_iff.1 hx).1
  obtain ⟨d, hd1, hd2⟩ := List.mem_map.1 hd
  obtain ⟨hd1, hd3⟩ := List.mem_filter.1 hd1
  have : c = d := by
    have hl := s.once c.1 hw
    have m1 : c ∈ calls.filter (fun x => x.1 == c.1) := List.mem_filter.2 ⟨hc, by simp⟩
    have m2 : d ∈ calls.filter (fun x => x.1 == c.1) := List.mem_filter.2 ⟨hd1, by simp [hd2]⟩
    match hq : calls.filter (fun x => x.1 == c.1), hl with
    | [], _ => rw [hq] at m1; cases m1
    | [y], _ => rw [hq] at m1 m2; rw [List.mem_singleton.1 m1, List.mem_singleton.1 m2]
    | _ :: _ :: _, _ => rw [hq] at hl; simp only [List.length_cons] at hl; omega
  rw [this]
  cases hx : d.2 with
  | Done => rfl
  | Failed => rw [hx] at hd3; cases hd3
  | Lost => rw [hx] at hd3; cases hd3

/-- **No dead steps**: every step is called in some run. -/
theorem no_dead_steps (steps : alloc.vec.Vec Step) {i : Usize} (hi : i.val < (list steps).length) :
    ∃ r calls, History steps r calls ∧ Run.next r = ok (.Call i) := by
  obtain ⟨r', more, h1, h2, h3⟩ := go_on (.new (steps := steps) rfl) rfl i.val (by simpa using Nat.le_of_lt hi)
  have h3 : r'.step.val = i.val := by simpa using h3
  refine ⟨r', _, h1, ?_⟩
  obtain ⟨n, hn, h4, -, -⟩ := next_exact r'
  rw [hn, (h4 i).2 ⟨h2, by rw [(sound h1).steps_eq, h3]; exact hi, (UScalar.eq_of_val_eq h3).symm⟩]

/-- **Steps run in order**: when a step is called, just those before it have been done, each
once and in order. -/
theorem steps_run_in_order {steps : alloc.vec.Vec Step} {r : Run} {newer older : List Call} {i : Nat} {o : Outcome}
    (h : History steps r (newer ++ (i, o) :: older)) : done older = upTo i := by
  obtain ⟨r0, h0⟩ := tail h
  obtain ⟨r1, j, h1, h2, h3, -⟩ := call_inv h0
  obtain ⟨-, -, rfl⟩ := next_call h2
  have h3 : i = r1.step.val := h3
  rw [(sound h1).dones, h3]

/-- **Nothing runs after a failure**: a call that failed is the last, and so is a write that
was sent and not answered. -/
theorem nothing_runs_after_a_failure {steps : alloc.vec.Vec Step} {i : Nat} {o : Outcome} {older : List Call}
    (hf : o = .Failed ∨ o = .Lost ∧ writes steps i) :
    ∀ {newer : List Call} {r : Run}, History steps r (newer ++ (i, o) :: older) → newer = []
  | [], _, _ => rfl
  | c :: newer, _, h => by
    exfalso
    obtain ⟨r0, j, h0, h1, -, -⟩ := call_inv h
    obtain rfl := nothing_runs_after_a_failure hf h0
    obtain ⟨hs, -, -⟩ := next_call h1
    obtain ⟨r1, k, h2, h3, h4, h5⟩ := call_inv h0
    obtain ⟨hs1, hlt, rfl⟩ := next_call h3
    obtain ⟨r2, h6, -, h7⟩ := report_exact r1 o hs1 hlt
    obtain rfl := RustM.ok_injective (h5.symm.trans h6)
    rcases hf with rfl | ⟨rfl, s, hw1, hw2⟩
    · rw [h7.2.1] at hs; cases hs
    · rcases h7.2.2.2 with h8 | ⟨h8, -⟩
      · rw [h8] at hs; cases hs
      · have h4 : i = r1.step.val := h4
        have hst := (sound h2).steps_eq
        subst hst
        rw [h4, List.getElem?_eq_getElem hlt] at hw1
        rw [Option.some.inj hw1, hw2] at h8; cases h8

/-- **A write is sent at most once** in a run. -/
theorem a_write_is_sent_once {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls)
    {i : Nat} (hw : writes steps i) : (calls.filter fun c => c.1 == i).length ≤ 1 := (sound h).once i hw

/-- When it says it stopped at a step, just those before it are done. -/
theorem stops_where_it_says {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls)
    {i : Usize} (hs : Run.next r = ok (.Stopped i)) : i.val < (list steps).length ∧ done calls = upTo i.val := by
  obtain ⟨n, hn, -, -, h1⟩ := next_exact r
  obtain ⟨h2, rfl⟩ := (h1 i).1 (RustM.ok_injective (hn.symm.trans hs))
  exact ⟨(sound h).within h2, (sound h).dones⟩

/-- **"Safe to run again" means it**: it says so just when no write was done, and none was
sent and not answered. -/
theorem safe_means_safe {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls) :
    Run.run_again r = ok .Safe ↔ ∀ c ∈ calls, writes steps c.1 → c.2 = .Failed := by
  have hw := (sound h).wrote
  have hl := (sound h).lost
  have : Run.run_again r = ok .Safe ↔ ¬ r.wrote = true ∧ ¬ r.lost = true := by
    unfold Run.run_again; cases r.wrote <;> cases r.lost <;> simp
  rw [this, hw, hl]
  constructor
  · rintro ⟨h1, h2⟩ c hc hcw
    cases hx : c.2 with
    | Done => exact absurd ⟨c, hc, hx, hcw⟩ h1
    | Failed => rfl
    | Lost => exact absurd ⟨c, hc, hx, hcw⟩ h2
  · intro h1
    constructor <;> rintro ⟨c, hc, h2, h3⟩ <;> · rw [h1 c hc h3] at h2; cases h2

/-- It says that a write would be repeated just when one was done. -/
theorem repeats_means_repeats {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} (h : History steps r calls) :
    Run.run_again r = ok .Repeats ↔ ∃ c ∈ calls, c.2 = .Done ∧ writes steps c.1 := by
  rw [← (sound h).wrote]
  unfold Run.run_again; cases r.wrote <;> cases r.lost <;> simp

/-- They always answer: no panic, no overflow. -/
theorem next_returns (r : Run) : ∃ n, Run.next r = ok n := by
  obtain ⟨n, h, _⟩ := next_exact r; exact ⟨n, h⟩

theorem report_returns {steps : alloc.vec.Vec Step} {r : Run} {calls : List Call} {i : Usize}
    (_ : History steps r calls) (hn : Run.next r = ok (.Call i)) (o : Outcome) : ∃ r', Run.report r o = ok r' := by
  obtain ⟨h1, h2, -⟩ := next_call hn
  obtain ⟨r', h, _⟩ := report_exact r o h1 h2; exact ⟨r', h⟩

theorem run_again_returns (r : Run) : ∃ a, Run.run_again r = ok a := by
  unfold Run.run_again; cases r.wrote <;> cases r.lost <;> simp

end workflows
