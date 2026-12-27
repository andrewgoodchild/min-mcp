import Audit.Verification.Functions
/-! # What is proved about min-mcp's audit log

`genesis`, `check`, `resume`, `Log.add` and `Log.wrote` below are the functions in
`src/audit_core.rs`, translated from the Rust that min-mcp runs. `check` is what
`minmcp audit-verify` asks about each line.

To know what is claimed, read the definitions and the theorems whose names are in
section 3. Lean checks the rest. -/
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open proofs

namespace audit

/-! ## 1. Definitions -/

/-- A line's text without its tag: what min-mcp was asked to record. -/
def bodyOf (line : Bytes) : Bytes := line.take (line.length - 74) ++ [125#u8]
/-- A line's tag, the value of its last field. -/
def tagOf (line : Bytes) : Bytes := (line.drop (line.length - 66)).take 64

/-- Lines as they stand in a file: each with a line break after it. -/
def asText (lines : List (Slice U8)) : Bytes := (lines.map (·.val ++ [10#u8])).flatten

/-- `audit-verify` accepts `lines` one after another, and gets from `tip` to `tip'`. -/
def Accepts {M : Type} (I : Mac M) (key : M) : Tip → List (Slice U8) → Tip → Prop
  | tip, [], tip' => tip' = tip
  | tip, l :: ls, tip' => ∃ next, check I key tip l = ok (.Some next) ∧ Accepts I key next ls tip'

/-- `audit-verify` passes a log of these lines. -/
def Passes {M : Type} (I : Mac M) (key : M) (lines : List (Slice U8)) (tip : Tip) : Prop :=
  ∃ start, genesis = ok start ∧ Accepts I key start lines tip

/-- All that min-mcp can do to a log, in any order: `History log file bodies` says it
can get to where `log` is its state, `file` is what the file holds, and `bodies` is
what it was asked to record. -/
inductive History {M : Type} (I : Mac M) (key : M) : Log → Bytes → List Bytes → Prop
  /-- A new log. -/
  | new {tip : Tip} {none : alloc.vec.Vec U8} : genesis = ok tip → alloc.vec.Vec.new U8 = ok none →
      History I key { tip := tip, pending := none } [] []
  /-- A line is recorded, or refused. -/
  | add {log log' : Log} {file : Bytes} {bodies : List Bytes} {body : Slice U8} {added : Bool} :
      History I key log file bodies → Log.add I log key body = ok (added, log') →
      History I key log' file (if added then bodies ++ [body.val] else bodies)
  /-- The file takes some of what is owed to it: all, a part, or none if the disk is full. -/
  | wrote {log log' : Log} {file : Bytes} {bodies : List Bytes} {n : Usize} :
      History I key log file bodies → n.val ≤ (Slice.val log.pending).length → Log.wrote log n = ok log' →
      History I key log' (file ++ (Slice.val log.pending).take n.val) bodies
  /-- min-mcp starts again on a log that passes, from the last line and its number.
  All that is owed is that line's own line break, if it has none. -/
  | restart {lines : List (Slice U8)} {last : Slice U8} {tip tip' : Tip} {n : U64} {file : Bytes}
      {owed : alloc.vec.Vec U8} :
      Passes I key (lines ++ [last]) tip' → (∀ l ∈ lines ++ [last], 10#u8 ∉ l.val) →
      n.val = lines.length + 1 → resume last n = ok (.Some tip) →
      file ++ Slice.val owed = asText (lines ++ [last]) →
      History I key { tip := tip, pending := owed } file ((lines ++ [last]).map (bodyOf ·.val))

/-- The texts whose tags a log claims to hold, in order: for each line, the tag before
it, its number, and its body. -/
def signedTexts : Bytes → Nat → List (Slice U8) → List Bytes
  | _, _, [] => []
  | prev, n, l :: ls =>
    signedText prev n (l.val.take (l.val.length - 74)) :: signedTexts (tagOf l.val) (n + 1) ls

def genesisText : Bytes := [103#u8, 101#u8, 110#u8, 101#u8, 115#u8, 105#u8, 115#u8]

/-- **The assumption about HMAC-SHA256.** Every text that `file` holds a valid tag for
is one that min-mcp signed when it wrote `written`: without the key, nobody can make
a tag for any other. -/
def Unforged (file written : List (Slice U8)) : Prop :=
  ∀ text ∈ signedTexts genesisText 1 file, text ∈ signedTexts genesisText 1 written

/-- Tags are lower-case hex. -/
def Hex {M : Type} (I : Mac M) : Prop := ∀ key text tag, I.tag key text = ok tag →
  ∀ b ∈ tag.val, b.val ∈ [48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102]

/-! ## 2. Steps on the way -/

variable {M : Type} {I : Mac M} {key : M}

theorem line_parts {head tag : Bytes} (h : tag.length = 64) :
    (lineOf head tag).take ((lineOf head tag).length - 74) = head ∧ tagOf (lineOf head tag) = tag := by
  have hl : (lineOf head tag).length = head.length + 74 := by simp [lineOf, beforeTag, h]
  constructor
  · rw [hl]; simp [lineOf]
  · unfold tagOf
    rw [hl, show head.length + 74 - 66 = (head ++ beforeTag).length by simp [beforeTag], lineOf,
      List.append_assoc (head ++ beforeTag), List.drop_left, ← h, List.take_left]

/-- What an accepted line is. -/
theorem check_line {tip next : Tip} {line : Slice U8} (h : check I key tip line = ok (.Some next)) :
    ∃ (text : Slice U8) (tag : Array U8 64#usize), I.tag key text = ok tag ∧
      text.val = signedText (Slice.val tip.prev) tip.seq.val (line.val.take (line.val.length - 74)) ∧
      line.val = lineOf (line.val.take (line.val.length - 74)) tag.val ∧
      tagOf line.val = tag.val ∧ Slice.val next.prev = tag.val ∧ next.seq.val = tip.seq.val + 1 := by
  obtain ⟨-, head, hh, l, hl, he⟩ := check_ok h
  obtain ⟨text, tag, ht, hx, hline, hp, hs⟩ := signed_line_ok hl
  rw [he] at hline
  have h64 : tag.val.length = 64 := by simpa using tag.property
  refine ⟨text, tag, ht, by rw [← hh]; exact hx, by rw [← hh]; exact hline, ?_, hp, hs⟩
  rw [hline]; exact (line_parts h64).2

theorem accepts_append {t t' : Tip} {a b : List (Slice U8)} :
    Accepts I key t (a ++ b) t' ↔ ∃ u, Accepts I key t a u ∧ Accepts I key u b t' := by
  induction a generalizing t with
  | nil => simp [Accepts]
  | cons l a ih =>
    simp only [List.cons_append, Accepts, ih]
    constructor
    · rintro ⟨n, h, u, h1, h2⟩; exact ⟨u, ⟨n, h, h1⟩, h2⟩
    · rintro ⟨u, ⟨n, h, h1⟩, h2⟩; exact ⟨n, h, u, h1, h2⟩

theorem accepts_seq {t t' : Tip} {ls : List (Slice U8)} (h : Accepts I key t ls t') :
    t'.seq.val = t.seq.val + ls.length := by
  induction ls generalizing t with
  | nil => rw [h]; simp
  | cons l ls ih =>
    obtain ⟨n, hc, h⟩ := h
    obtain ⟨_, _, _, _, _, _, _, hs⟩ := check_line hc
    rw [ih h, hs, List.length_cons]; omega

theorem tip_ext {a b : Tip} (h : a.seq.val = b.seq.val) (h' : Slice.val a.prev = Slice.val b.prev) : a = b := by
  cases a; cases b
  simp only [Tip.mk.injEq]
  exact ⟨UScalar.eq_of_val_eq h, Slice.ext _ _ h'⟩

theorem hex_no (hx : Hex I) {text : Slice U8} {tag : Array U8 64#usize} (h : I.tag key text = ok tag)
    {b : U8} (hb : b.val < 48) : b ∉ tag.val := by
  intro hm
  have := hx _ _ _ h b hm
  simp at this; omega

theorem line_no_break (hx : Hex I) {text : Slice U8} {tag : Array U8 64#usize}
    (h : I.tag key text = ok tag) {head : Bytes} (hh : 10#u8 ∉ head) : 10#u8 ∉ lineOf head tag.val := by
  simp only [lineOf, List.mem_append, not_or]
  exact ⟨⟨⟨hh, by simp [beforeTag]⟩, hex_no hx h (by simp)⟩, by simp⟩

theorem split_at {x : U8} {a a' b b' : Bytes} (h : x ∉ a) (h' : x ∉ a') (e : a ++ x :: b = a' ++ x :: b') :
    a = a' ∧ b = b' := by
  induction a generalizing a' with
  | nil =>
    cases a' with
    | nil => exact ⟨rfl, (List.cons.inj e).2⟩
    | cons y a' => exact absurd (List.cons.inj e).1 (fun e => h' (by simp [e]))
  | cons z a ih =>
    cases a' with
    | nil => exact absurd (List.cons.inj e).1 (fun e => h (by simp [e]))
    | cons y a' =>
      obtain ⟨e1, e2⟩ := List.cons.inj e
      obtain ⟨r1, r2⟩ := ih (fun m => h (by simp [m])) (fun m => h' (by simp [m])) e2
      exact ⟨by rw [e1, r1], r2⟩

/-- Lines are told apart by the breaks between them. -/
theorem asText_prefix {a b : List (Slice U8)} {rest : Bytes} (ha : ∀ l ∈ a, 10#u8 ∉ l.val)
    (hb : ∀ l ∈ b, 10#u8 ∉ l.val) (h : asText a ++ rest = asText b) : a <+: b := by
  induction a generalizing b with
  | nil => exact List.nil_prefix
  | cons x a ih =>
    cases b with
    | nil => simp [asText] at h
    | cons y b =>
      simp only [asText, List.map_cons, List.flatten_cons, List.append_assoc, List.singleton_append,
        List.cons_append, List.nil_append] at h
      obtain ⟨h1, h2⟩ := split_at (ha x (by simp)) (hb y (by simp)) h
      rw [Slice.ext _ _ h1]
      exact List.cons_prefix_cons.2 ⟨rfl, ih (fun l hl => ha l (by simp [hl])) (fun l hl => hb l (by simp [hl])) h2⟩

theorem decimal_no_sep : ∀ n, 31#u8 ∉ decimal n := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
    rw [decimal, List.mem_append, not_or]
    constructor
    · split
      · exact ih _ (by omega)
      · simp
    · intro h
      have := congrArg UScalar.val (List.mem_singleton.1 h)
      rw [digit_val] at this; simp at this; omega

theorem decimal_ne_nil (n : Nat) : decimal n ≠ [] := by rw [decimal]; simp

theorem decimal_inj : ∀ n m, decimal n = decimal m → n = m := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
    intro m h
    rw [decimal, decimal.eq_def m] at h
    obtain ⟨h1, h2⟩ := List.append_inj' h rfl
    have h2 := congrArg UScalar.val (List.singleton_inj.1 h2)
    rw [digit_val, digit_val] at h2
    split at h1 <;> split at h1
    · have := ih _ (by omega) _ h1; omega
    · exact absurd h1 (decimal_ne_nil _)
    · exact absurd h1.symm (decimal_ne_nil _)
    · omega

theorem signedText_inj {p p' h h' : Bytes} {n n' : Nat} (hp : 31#u8 ∉ p) (hp' : 31#u8 ∉ p')
    (e : signedText p n h = signedText p' n' h') : p = p' ∧ n = n' ∧ h = h' := by
  simp only [signedText, List.append_assoc, List.singleton_append, List.cons_append, List.nil_append] at e
  obtain ⟨h1, e⟩ := split_at hp hp' e
  obtain ⟨h2, e⟩ := split_at (decimal_no_sep _) (decimal_no_sep _) e
  exact ⟨h1, decimal_inj _ _ h2, List.append_cancel_right e⟩

/-- The `k`th line of an accepted log, and the text its tag covers. -/
theorem accepts_get (hx : Hex I) {t t' : Tip} {ls : List (Slice U8)} (h : Accepts I key t ls t')
    (ht : 31#u8 ∉ Slice.val t.prev) {k : Nat} {l : Slice U8} (hk : ls[k]? = some l) :
    ∃ (text : Slice U8) (tag : Array U8 64#usize) (p : Bytes), I.tag key text = ok tag ∧ 31#u8 ∉ p ∧
      (signedTexts (Slice.val t.prev) t.seq.val ls)[k]? = some text.val ∧
      text.val = signedText p (t.seq.val + k) (l.val.take (l.val.length - 74)) ∧
      l.val = lineOf (l.val.take (l.val.length - 74)) tag.val := by
  induction ls generalizing t k with
  | nil => simp at hk
  | cons x ls ih =>
    obtain ⟨n, hc, h⟩ := h
    obtain ⟨text, tag, h1, h2, h3, h4, h5, h6⟩ := check_line hc
    cases k with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hk
      subst hk
      exact ⟨text, tag, _, h1, ht, by simp [signedTexts, h2], h2, h3⟩
    | succ k =>
      obtain ⟨text', tag', p, a, b, c, d, e⟩ :=
        ih h (by rw [h5]; exact hex_no hx h1 (by simp)) (by simpa using hk)
      refine ⟨text', tag', p, a, b, ?_, ?_, e⟩
      · simpa [signedTexts, h4, h5, h6] using c
      · rw [d, h6]; congr 1; omega

theorem signedTexts_get {p : Bytes} {n : Nat} {ls : List (Slice U8)} {x : Bytes}
    (h : x ∈ signedTexts p n ls) : ∃ (k : Nat) (l : Slice U8), ls[k]? = some l ∧ (signedTexts p n ls)[k]? = some x := by
  obtain ⟨k, hk⟩ := List.getElem?_of_mem h
  have : (signedTexts p n ls).length = ls.length := by
    clear h hk
    induction ls generalizing p n with
    | nil => rfl
    | cons l ls ih => simp [signedTexts, ih]
  have hlt : k < ls.length := by rw [← this]; exact (List.getElem?_eq_some_iff.1 hk).1
  exact ⟨k, ls[k], List.getElem?_eq_getElem hlt, hk⟩

/-! ## 3. The theorems -/

/-- **A log that min-mcp wrote passes.** Whatever was recorded, however the disk filled
up and recovered, and however often it was started again: the file, with what is still
owed to it, is a log that passes, and it holds just what min-mcp was asked to record,
in that order. -/
theorem untouched_log_passes (hx : Hex I) {log : Log} {file : Bytes} {bodies : List Bytes}
    (h : History I key log file bodies) :
    ∃ lines, Passes I key lines log.tip ∧ file ++ Slice.val log.pending = asText lines ∧
      lines.map (bodyOf ·.val) = bodies ∧ ∀ l ∈ lines, 10#u8 ∉ l.val := by
  induction h with
  | new hg hv => exact ⟨[], ⟨_, hg, rfl⟩, by simp [asText, empty_vec hv], rfl, by simp⟩
  | @add log log' file bodies body added h ha ih =>
    obtain ⟨lines, ⟨g, hg, hp⟩, hf, hb, hn⟩ := ih
    obtain ⟨h0, h1⟩ := add_ok ha
    cases added with
    | false => rw [h0 rfl]; exact ⟨lines, ⟨g, hg, hp⟩, hf, by simpa using hb, hn⟩
    | true =>
      obtain ⟨hno, head, line, hbody, hl, hpend⟩ := h1 rfl
      obtain ⟨text, tag, ht, -, hline, -, -⟩ := signed_line_ok hl
      have h64 : tag.val.length = 64 := by simpa using tag.property
      obtain ⟨line, hck, hline, hpend⟩ : ∃ l : Slice U8, check I key log.tip l = ok (.Some log'.tip) ∧
          l.val = lineOf head.val tag.val ∧
          Slice.val log'.pending = Slice.val log.pending ++ l.val ++ [10#u8] :=
        ⟨line, check_total hl, hline, hpend⟩
      refine ⟨lines ++ [line], ⟨g, hg, accepts_append.2 ⟨_, hp, _, hck, rfl⟩⟩, ?_, ?_, ?_⟩
      · rw [hpend, ← List.append_assoc, ← List.append_assoc, hf]; simp [asText]
      · rw [List.map_append, hb]
        simp only [List.map_cons, List.map_nil, bodyOf, ite_true]
        rw [hline, (line_parts h64).1, hbody]
      · intro l hm
        rcases List.mem_append.1 hm with hm | hm
        · exact hn l hm
        · rw [List.mem_singleton.1 hm, hline]
          exact line_no_break hx ht (fun hm => hno (by rw [hbody]; simp [hm]))
  | wrote h hle hw ih =>
    obtain ⟨lines, hp, hf, hb, hn⟩ := ih
    obtain ⟨h1, h2⟩ := wrote_ok hw
    exact ⟨lines, by rw [h1]; exact hp, by rw [h2, List.append_assoc, List.take_append_drop, hf], hb, hn⟩
  | @restart lines last tip tip' n file owed hp hn hlen hr hf =>
    refine ⟨lines ++ [last], ?_, hf, rfl, hn⟩
    obtain ⟨g, hg, hp⟩ := hp
    have hs := accepts_seq hp
    obtain ⟨u, hu, w, hw, hw'⟩ := accepts_append.1 hp
    have hw' : tip' = w := hw'
    obtain ⟨-, tag, -, -, -, htag, hprev, -⟩ := check_line hw
    obtain ⟨r1, r2⟩ := resume_ok hr
    have : tip = tip' := by
      apply tip_ext
      · rw [r1, hs, (genesis_ok hg).1, hlen]; simp; omega
      · rw [r2, hw', hprev, ← htag]; rfl
    exact ⟨g, hg, this ▸ hp⟩

/-- **So does any part of it, cut at a line's end**, such as what a crash leaves once an
unfinished last line is removed. With `History.restart`, min-mcp can go on from there. -/
theorem cut_log_passes (hx : Hex I) {log : Log} {file : Bytes} {bodies : List Bytes}
    (h : History I key log file bodies) {kept : List (Slice U8)} (hk : ∀ l ∈ kept, 10#u8 ∉ l.val)
    (hf : asText kept <+: file) : ∃ tip, Passes I key kept tip ∧ kept.map (bodyOf ·.val) <+: bodies := by
  obtain ⟨lines, ⟨g, hg, hp⟩, hfile, hb, hn⟩ := untouched_log_passes hx h
  obtain ⟨rest, hrest⟩ := hf
  obtain ⟨more, rfl⟩ := asText_prefix (rest := rest ++ Slice.val log.pending) hk hn
    (by rw [← List.append_assoc, hrest, hfile])
  obtain ⟨u, hu, -⟩ := accepts_append.1 hp
  exact ⟨u, ⟨g, hg, hu⟩, by rw [← hb, List.map_append]; exact List.prefix_append _ _⟩

/-- **A log that passes is what min-mcp wrote.** Nothing in it was changed, inserted,
moved or removed: it is the first so many lines, byte for byte. Lines cut from the END
are not noticed, which is why it says "the first so many". -/
theorem passing_log_was_not_altered (hx : Hex I) {file written : List (Slice U8)} {tip tip' : Tip}
    (hw : Passes I key written tip') (hf : Passes I key file tip) (unforged : Unforged file written) :
    file <+: written := by
  obtain ⟨g, hg, hw⟩ := hw
  obtain ⟨g', hg', hf⟩ := hf
  obtain rfl : g = g' := RustM.ok_injective (hg.symm.trans hg')
  obtain ⟨h1, h2⟩ := genesis_ok hg
  have h31 : 31#u8 ∉ Slice.val g.prev := by rw [h2]; simp
  rw [List.prefix_iff_getElem?]
  intro k hk
  obtain ⟨text, tag, p, a, b, c, d, e⟩ := accepts_get hx hf h31 (List.getElem?_eq_getElem hk)
  rw [h1, h2] at c
  obtain ⟨j, l, hj, hj'⟩ := signedTexts_get (unforged _ (List.mem_of_getElem? c))
  obtain ⟨text', tag', p', a', b', c', d', e'⟩ := accepts_get hx hw h31 hj
  rw [h1, h2] at c'
  have ht : text.val = text'.val := Option.some.inj (hj'.symm.trans c')
  obtain ⟨-, hn, hh⟩ := signedText_inj b b' (d.symm.trans (ht.trans d'))
  obtain rfl : k = j := by omega
  have ht : text = text' := Slice.ext _ _ ht
  subst ht
  have htag : tag = tag' := RustM.ok_injective (a.symm.trans a')
  rw [hj]; congr 1
  exact Slice.ext _ _ (by rw [e', e, hh, htag])

/-- **The two together.** If a file passes, then what it says was recorded is what
min-mcp was asked to record, from the start and in order. -/
theorem passing_log_is_true (hx : Hex I) {log : Log} {disk : Bytes} {bodies : List Bytes}
    (h : History I key log disk bodies) :
    ∃ written, disk ++ Slice.val log.pending = asText written ∧
      ∀ file tip, Passes I key file tip → Unforged file written →
        file <+: written ∧ file.map (bodyOf ·.val) <+: bodies := by
  obtain ⟨written, hp, hf, hb, -⟩ := untouched_log_passes hx h
  refine ⟨written, hf, fun file tip hfile hu => ?_⟩
  have := passing_log_was_not_altered hx hp hfile hu
  exact ⟨this, hb ▸ this.map _⟩

/-- **What was logged is in the file.** Once `saved` says yes, the file holds every line
that was recorded, whole, and nothing is owed to it. This is what a call waits for under
`log_before_send`. -/
theorem saved_means_in_the_file (hx : Hex I) {log : Log} {file : Bytes} {bodies : List Bytes}
    (h : History I key log file bodies) (hs : Log.saved log = ok true) :
    ∃ lines, Passes I key lines log.tip ∧ file = asText lines ∧ lines.map (bodyOf ·.val) = bodies := by
  obtain ⟨lines, hp, hf, hb, -⟩ := untouched_log_passes hx h
  have he : Slice.val log.pending = [] := saved_ok hs
  exact ⟨lines, hp, by rw [← hf, he, List.append_nil], hb⟩

/-- A body that is refused leaves no trace. -/
theorem refused_changes_nothing {log log' : Log} {body : Slice U8}
    (h : Log.add I log key body = ok (false, log')) : log' = log := (add_ok h).1 rfl

end audit
