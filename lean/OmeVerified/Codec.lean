/-
The byte reader (`ome_arith::Cursor`) and the structural parse of a message
envelope (`ome_arith::parse_envelope`), proved against `OmeSpec/Codec.lean`.

These are the first functions that touch bytes arriving from the relay, so
their inputs are chosen by an attacker. The theorems have no assumption about
the input:

  `Cursor.*.spec`           every read is in bounds, never panics, and returns
                            what the specification's reader returns
  `be_u16.spec`, `be_u32.spec`   the integer encoders write big-endian bytes
  `parse_envelope.spec`     for ANY bytes, the parser returns normally and
                            decides exactly as `OmeSpec.Codec.decode`
  `parse_envelope.never_panics`  the same, said plainly
  `parse_envelope.spec_layout`   an accepted message is exactly
                            `63 + payload_len + auth_len` bytes long, with the
                            payload within the limit: so the four ranges that
                            `ome-core/src/envelope.rs` copies out are in bounds

With `OmeSpec.Codec.decode_encode` and `encode_decode` this gives: the Rust
parser accepts exactly the encodings of envelopes, and nothing else.

Not covered: the decoders built on top of the reader (setup messages, key
shares, protocol messages). They use only the proved reader to get at their
input, but their own logic is not translated.
-/
import OmeArith
import OmeSpec.Codec

open Aeneas Aeneas.Std Result
open OmeSpec

namespace OmeVerified

/-- A list of Rust bytes as a list of numbers. -/
def bytesOf (l : List U8) : List ℕ := l.map (·.val)

@[simp] theorem bytesOf_length (l : List U8) : (bytesOf l).length = l.length := by simp [bytesOf]

theorem bytesOf_getD (l : List U8) (i : ℕ) (h : i < l.length) : (bytesOf l).getD i 0 = (l[i]).val := by
  simp [bytesOf, List.getD_eq_getElem?_getD, h]

theorem be_u16.spec (v : U16) : ome_arith.be_u16 v ⦃ a => bytesOf a.val = Codec.beU16 v.val ⦄ := by
  unfold ome_arith.be_u16
  step*
  simp [bytesOf, Codec.beU16, *]
  scalar_tac

theorem be_u32.spec (v : U32) : ome_arith.be_u32 v ⦃ a => bytesOf a.val = Codec.beU32 v.val ⦄ := by
  unfold ome_arith.be_u32
  step*
  simp [bytesOf, Codec.beU32, *]
  scalar_tac

/-- The bytes a cursor has not read yet. -/
def rest (c : ome_arith.Cursor) : List ℕ := bytesOf (c.buf.val.drop c.pos.val)

/-- The cursor's position is inside its buffer. -/
def Inv (c : ome_arith.Cursor) : Prop := c.pos.val ≤ c.buf.length

theorem rest_length (c : ome_arith.Cursor) : (rest c).length = c.buf.length - c.pos.val := by
  simp [rest]

theorem Cursor.new.spec (buf : Slice U8) :
    ome_arith.Cursor.new buf ⦃ c => Inv c ∧ c.buf = buf ∧ rest c = bytesOf buf.val ⦄ := by
  unfold ome_arith.Cursor.new
  simp [Inv, rest]

theorem Cursor.remaining.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.remaining c ⦃ n => n.val = (rest c).length ⦄ := by
  unfold ome_arith.Cursor.remaining
  simp only [Inv] at hinv
  step*
  simp [rest_length, *]

theorem Cursor.take.spec (c : ome_arith.Cursor) (n : Usize) (hinv : Inv c) :
    ome_arith.Cursor.take c n ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.take n.val (rest c) with
      | some (x, r) => (∃ s, o = some s ∧ bytesOf s.val = x) ∧ rest c' = r
      | none => o = none ∧ c' = c ⦄ := by
  unfold ome_arith.Cursor.take
  simp only [Inv] at hinv
  simp only []
  step as ⟨i1, hi1⟩
  split
  · rename_i hgt
    simp only [WP.spec_ok]
    have : ¬ n.val ≤ (rest c).length := by rw [rest_length]; scalar_tac
    simp [Codec.take, this, Inv, hinv]
  · rename_i hle
    step as ⟨e, he⟩
    step as ⟨out, hout, houtlen⟩
    have hn : n.val ≤ (rest c).length := by rw [rest_length]; scalar_tac
    simp only [Codec.take, hn, ite_true, Inv]
    refine ⟨by scalar_tac, ⟨out, rfl, ?_⟩, ?_⟩
    · simp [rest, bytesOf, hout, List.slice, he, List.map_take, List.map_drop]
    · simp [rest, bytesOf, he, List.map_drop, List.drop_drop]

theorem Cursor.u8.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.u8 c ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.readU8 (rest c) with
      | some (b, r) => (∃ v, o = some v ∧ v.val = b) ∧ rest c' = r
      | none => o = none ∧ c' = c ⦄ := by
  unfold ome_arith.Cursor.u8
  step with Cursor.take.spec as ⟨o, c1, hinv1, hbuf1, hspec⟩
  rcases h1 : Codec.take 1 (rest c) with _ | ⟨x, r⟩
  · simp only [h1] at hspec
    obtain ⟨rfl, rfl⟩ := hspec
    simp [Codec.readU8, h1, hinv]
  · simp only [h1] at hspec
    obtain ⟨⟨s, rfl, hs⟩, hr⟩ := hspec
    have hlen : s.length = 1 := by
      have := (Codec.take_eq_some h1).2
      rw [← hs] at this
      simpa using this
    simp only []
    step as ⟨i, hi⟩
    simp only [Codec.readU8, h1, hinv1, hbuf1, true_and]
    refine ⟨⟨i, rfl, ?_⟩, hr⟩
    rw [← hs, bytesOf_getD _ _ (by scalar_tac), hi]

theorem take_some_length {n : ℕ} {l : List ℕ} {x r : List ℕ} {s : Slice U8}
    (h : Codec.take n l = some (x, r)) (hs : bytesOf s.val = x) : s.length = n := by
  have := (Codec.take_eq_some h).2
  rw [← hs] at this
  simpa using this

theorem Cursor.u16.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.u16 c ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.readU16 (rest c) with
      | some (b, r) => (∃ v, o = some v ∧ v.val = b) ∧ rest c' = r
      | none => o = none ∧ c' = c ⦄ := by
  unfold ome_arith.Cursor.u16
  step with Cursor.take.spec as ⟨o, c1, hinv1, hbuf1, hspec⟩
  rcases h1 : Codec.take 2 (rest c) with _ | ⟨x, r⟩
  · simp only [h1] at hspec
    obtain ⟨rfl, rfl⟩ := hspec
    simp [Codec.readU16, h1, hinv]
  · simp only [h1] at hspec
    obtain ⟨⟨s, rfl, hs⟩, hr⟩ := hspec
    have hlen := take_some_length h1 hs
    simp only []
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    have hv1 : i1.val = i.val := by rw [hi1]; exact U8.cast_U16_val_eq i
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    have hv4 : i4.val = i3.val := by rw [hi4]; exact U8.cast_U16_val_eq i3
    step as ⟨i5, hi5⟩
    simp only [Codec.readU16, h1, hinv1, hbuf1, true_and]
    refine ⟨⟨i5, rfl, ?_⟩, hr⟩
    rw [← hs, bytesOf_getD _ 0 (by scalar_tac), bytesOf_getD _ 1 (by scalar_tac), ← hi, ← hi3]
    scalar_tac

theorem Cursor.u32.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.u32 c ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.readU32 (rest c) with
      | some (b, r) => (∃ v, o = some v ∧ v.val = b) ∧ rest c' = r
      | none => o = none ∧ c' = c ⦄ := by
  unfold ome_arith.Cursor.u32
  step with Cursor.take.spec as ⟨o, c1, hinv1, hbuf1, hspec⟩
  rcases h1 : Codec.take 4 (rest c) with _ | ⟨x, r⟩
  · simp only [h1] at hspec
    obtain ⟨rfl, rfl⟩ := hspec
    simp [Codec.readU32, h1, hinv]
  · simp only [h1] at hspec
    obtain ⟨⟨s, rfl, hs⟩, hr⟩ := hspec
    have hlen := take_some_length h1 hs
    simp only []
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    have hv1 : i1.val = i.val := by rw [hi1]; exact U8.cast_U32_val_eq i
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    have hv4 : i4.val = i3.val := by rw [hi4]; exact U8.cast_U32_val_eq i3
    step as ⟨i5, hi5⟩
    step as ⟨i6, hi6⟩
    step as ⟨i7, hi7⟩
    step as ⟨i8, hi8⟩
    have hv8 : i8.val = i7.val := by rw [hi8]; exact U8.cast_U32_val_eq i7
    step as ⟨i9, hi9⟩
    step as ⟨i10, hi10⟩
    step as ⟨i11, hi11⟩
    step as ⟨i12, hi12⟩
    have hv12 : i12.val = i11.val := by rw [hi12]; exact U8.cast_U32_val_eq i11
    step as ⟨i13, hi13⟩
    simp only [Codec.readU32, h1, hinv1, hbuf1, true_and]
    refine ⟨⟨i13, rfl, ?_⟩, hr⟩
    rw [← hs, bytesOf_getD _ 0 (by scalar_tac), bytesOf_getD _ 1 (by scalar_tac),
      bytesOf_getD _ 2 (by scalar_tac), bytesOf_getD _ 3 (by scalar_tac), ← hi, ← hi3, ← hi7, ← hi11]
    scalar_tac

theorem Cursor.bytes16.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.bytes16 c ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.bytes16 (rest c) with
      | some (x, r) => (∃ s, o = some s ∧ bytesOf s.val = x) ∧ rest c' = r
      | none => o = none ⦄ := by
  unfold ome_arith.Cursor.bytes16
  step with Cursor.u16.spec as ⟨o, c1, hinv1, hbuf1, hspec⟩
  rcases h1 : Codec.readU16 (rest c) with _ | ⟨n, r⟩
  · simp only [h1] at hspec
    obtain ⟨rfl, rfl⟩ := hspec
    simp [Codec.bytes16, h1, hinv]
  · simp only [h1] at hspec
    obtain ⟨⟨v, rfl, hv⟩, hr⟩ := hspec
    simp only []
    step as ⟨i, hi⟩
    have hiv : i.val = n := by rw [hi, U16.cast_Usize_val_eq, hv]
    step with Cursor.take.spec as ⟨o2, c2, hinv2, hbuf2, hspec2⟩
    simp only [Codec.bytes16, h1]
    rw [hiv, hr] at hspec2
    refine ⟨hinv2, by rw [hbuf2, hbuf1], ?_⟩
    rcases h2 : Codec.take n r with _ | ⟨x, r2⟩
    · simp only [h2] at hspec2 ⊢
      exact hspec2.1
    · simp only [h2] at hspec2 ⊢
      exact hspec2

theorem Cursor.bytes32.spec (c : ome_arith.Cursor) (hinv : Inv c) :
    ome_arith.Cursor.bytes32 c ⦃ o c' =>
      Inv c' ∧ c'.buf = c.buf ∧
      match Codec.bytes32 (rest c) with
      | some (x, r) => (∃ s, o = some s ∧ bytesOf s.val = x) ∧ rest c' = r
      | none => o = none ⦄ := by
  unfold ome_arith.Cursor.bytes32
  step with Cursor.u32.spec as ⟨o, c1, hinv1, hbuf1, hspec⟩
  rcases h1 : Codec.readU32 (rest c) with _ | ⟨n, r⟩
  · simp only [h1] at hspec
    obtain ⟨rfl, rfl⟩ := hspec
    simp [Codec.bytes32, h1, hinv]
  · simp only [h1] at hspec
    obtain ⟨⟨v, rfl, hv⟩, hr⟩ := hspec
    simp only []
    step as ⟨i, hi⟩
    have hiv : i.val = n := by rw [hi, U32.cast_Usize_val_eq, hv]
    step with Cursor.take.spec as ⟨o2, c2, hinv2, hbuf2, hspec2⟩
    simp only [Codec.bytes32, h1]
    rw [hiv, hr] at hspec2
    refine ⟨hinv2, by rw [hbuf2, hbuf1], ?_⟩
    rcases h2 : Codec.take n r with _ | ⟨x, r2⟩
    · simp only [h2] at hspec2 ⊢
      exact hspec2.1
    · simp only [h2] at hspec2 ⊢
      exact hspec2

/-! ## The message envelope -/

def toErr : ome_arith.EnvelopeError → Codec.ParseError
  | .Truncated => .truncated
  | .WrongMagic => .wrongMagic
  | .UnsupportedVersion => .unsupportedVersion
  | .PayloadTooLarge => .payloadTooLarge
  | .TrailingBytes => .trailingBytes

/-- What the Rust parser reports of an envelope: kind, round, sender, receiver,
payload length, length of the authentication field. -/
def summary (e : Codec.Envelope) : ℕ × ℕ × ℕ × ℕ × ℕ × ℕ :=
  (e.kind, e.round, e.sender, e.dest, e.payload.length, e.auth.length)

def toSpec : core.result.Result ome_arith.EnvelopeParts ome_arith.EnvelopeError →
    Except Codec.ParseError (ℕ × ℕ × ℕ × ℕ × ℕ × ℕ)
  | .Ok p => .ok (p.kind.val, p.round.val, p.from.val, p.to.val, p.payload_len.val, p.auth_len.val)
  | .Err e => .error (toErr e)

theorem bytesOf_eq_magic_iff (l : List U8) (hlen : l.length = 4) :
    bytesOf l = Codec.magic ↔
      ((bytesOf l).getD 0 0 = 79 ∧ (bytesOf l).getD 1 0 = 77 ∧ (bytesOf l).getD 2 0 = 69
        ∧ (bytesOf l).getD 3 0 = 77) := by
  match l, hlen with
  | [a, b, c, d], _ => simp [bytesOf, Codec.magic]

theorem parse_envelope.spec (bytes : Slice U8) (max_payload : Usize) :
    ome_arith.parse_envelope bytes max_payload ⦃ r =>
      toSpec r = (Codec.decode (bytesOf bytes.val) max_payload.val).map summary ⦄ := by
  unfold ome_arith.parse_envelope
  step with Cursor.new.spec as ⟨c, hinv, hbuf, hrest⟩
  step with Cursor.take.spec as ⟨o, c1, hinv1, hbuf1, hs1⟩
  unfold Codec.decode
  rw [hrest] at hs1
  rcases h1 : Codec.take 4 (bytesOf bytes.val) with _ | ⟨m, r1⟩
  · simp only [h1] at hs1
    obtain ⟨rfl, rfl⟩ := hs1
    simp [toSpec, toErr, Except.map]
  simp only [h1] at hs1 ⊢
  obtain ⟨⟨s, rfl, hs⟩, hr1⟩ := hs1
  have hlen := take_some_length h1 hs
  have hmag := bytesOf_eq_magic_iff s.val (by scalar_tac)
  rw [bytesOf_getD _ 0 (by scalar_tac), bytesOf_getD _ 1 (by scalar_tac),
    bytesOf_getD _ 2 (by scalar_tac), bytesOf_getD _ 3 (by scalar_tac), hs] at hmag
  simp only []
  step as ⟨i0, hi0⟩
  split
  · rename_i hne
    simp at hne
    have hm : m ≠ Codec.magic := fun hm => hne (by rw [hi0]; exact (hmag.mp hm).1)
    simp [hm, toSpec, toErr, Except.map]
  rename_i he0
  simp at he0
  step as ⟨i1, hi1⟩
  split
  · rename_i hne
    simp at hne
    have hm : m ≠ Codec.magic := fun hm => hne (by rw [hi1]; exact (hmag.mp hm).2.1)
    simp [hm, toSpec, toErr, Except.map]
  rename_i he1
  simp at he1
  step as ⟨i2, hi2⟩
  split
  · rename_i hne
    simp at hne
    have hm : m ≠ Codec.magic := fun hm => hne (by rw [hi2]; exact (hmag.mp hm).2.2.1)
    simp [hm, toSpec, toErr, Except.map]
  rename_i he2
  simp at he2
  step as ⟨i3, hi3⟩
  split
  · rename_i hne
    simp at hne
    have hm : m ≠ Codec.magic := fun hm => hne (by rw [hi3]; exact (hmag.mp hm).2.2.2)
    simp [hm, toSpec, toErr, Except.map]
  rename_i he3
  simp at he3
  have hm : m = Codec.magic := hmag.mpr ⟨by rw [← hi0]; exact he0, by rw [← hi1]; exact he1,
    by rw [← hi2]; exact he2, by rw [← hi3]; exact he3⟩
  simp only [hm, ne_eq, not_true_eq_false, ite_false]
  -- version
  step with Cursor.u8.spec as ⟨o1, c2, hinv2, hbuf2, hs2⟩
  rw [hr1] at hs2
  rcases h2 : Codec.readU8 r1 with _ | ⟨ver, r2⟩
  · simp only [h2] at hs2
    obtain ⟨rfl, rfl⟩ := hs2
    simp [toSpec, toErr, Except.map]
  simp only [h2] at hs2 ⊢
  obtain ⟨⟨v, rfl, hv2⟩, hr2⟩ := hs2
  simp only []
  split
  · rename_i hne
    simp at hne
    have hver : ver ≠ 0 := by rw [← hv2]; exact hne
    simp [hver, toSpec, toErr, Except.map]
  rename_i he
  simp at he
  have hver : ver = 0 := by rw [← hv2]; exact he
  simp only [hver, not_true_eq_false, ite_false]
  -- kind, psid, round, from, to, attempt
  step with Cursor.u8.spec as ⟨o2, c3, hinv3, hbuf3, hs3⟩
  rw [hr2] at hs3
  rcases h3 : Codec.readU8 r2 with _ | ⟨kind, r3⟩
  · simp only [h3] at hs3
    obtain ⟨rfl, rfl⟩ := hs3
    simp [toSpec, toErr, Except.map]
  simp only [h3] at hs3 ⊢
  obtain ⟨⟨v1, rfl, hv3⟩, hr3⟩ := hs3
  simp only []
  step with Cursor.take.spec as ⟨o3, c4, hinv4, hbuf4, hs4⟩
  rw [hr3] at hs4
  rcases h4 : Codec.take 32 r3 with _ | ⟨psid, r4⟩
  · simp only [h4] at hs4
    obtain ⟨rfl, rfl⟩ := hs4
    simp [toSpec, toErr, Except.map]
  simp only [h4] at hs4 ⊢
  obtain ⟨⟨s3, rfl, hsl4⟩, hr4⟩ := hs4
  simp only []
  step with Cursor.u8.spec as ⟨o4, c5, hinv5, hbuf5, hs5⟩
  rw [hr4] at hs5
  rcases h5 : Codec.readU8 r4 with _ | ⟨round, r5⟩
  · simp only [h5] at hs5
    obtain ⟨rfl, rfl⟩ := hs5
    simp [toSpec, toErr, Except.map]
  simp only [h5] at hs5 ⊢
  obtain ⟨⟨v2, rfl, hv5⟩, hr5⟩ := hs5
  simp only []
  step with Cursor.u8.spec as ⟨o5, c6, hinv6, hbuf6, hs6⟩
  rw [hr5] at hs6
  rcases h6 : Codec.readU8 r5 with _ | ⟨sender, r6⟩
  · simp only [h6] at hs6
    obtain ⟨rfl, rfl⟩ := hs6
    simp [toSpec, toErr, Except.map]
  simp only [h6] at hs6 ⊢
  obtain ⟨⟨v3, rfl, hv6⟩, hr6⟩ := hs6
  simp only []
  step with Cursor.u8.spec as ⟨o6, c7, hinv7, hbuf7, hs7⟩
  rw [hr6] at hs7
  rcases h7 : Codec.readU8 r6 with _ | ⟨dest, r7⟩
  · simp only [h7] at hs7
    obtain ⟨rfl, rfl⟩ := hs7
    simp [toSpec, toErr, Except.map]
  simp only [h7] at hs7 ⊢
  obtain ⟨⟨v4, rfl, hv7⟩, hr7⟩ := hs7
  simp only []
  step with Cursor.take.spec as ⟨o7, c8, hinv8, hbuf8, hs8⟩
  rw [hr7] at hs8
  rcases h8 : Codec.take 16 r7 with _ | ⟨attempt, r8⟩
  · simp only [h8] at hs8
    obtain ⟨rfl, rfl⟩ := hs8
    simp [toSpec, toErr, Except.map]
  simp only [h8] at hs8 ⊢
  obtain ⟨⟨s7, rfl, hsl8⟩, hr8⟩ := hs8
  simp only []
  -- payload length
  step with Cursor.u32.spec as ⟨o8, c9, hinv9, hbuf9, hs9⟩
  rw [hr8] at hs9
  rcases h9 : Codec.readU32 r8 with _ | ⟨plen, r9⟩
  · simp only [h9] at hs9
    obtain ⟨rfl, rfl⟩ := hs9
    simp [toSpec, toErr, Except.map]
  simp only [h9] at hs9 ⊢
  obtain ⟨⟨v5, rfl, hv9⟩, hr9⟩ := hs9
  simp only []
  step as ⟨payload_len, hpl⟩
  have hplv : payload_len.val = plen := by rw [hpl, U32.cast_Usize_val_eq, hv9]
  split
  · rename_i hgt
    have hmax : max_payload.val < plen := by rw [← hplv]; scalar_tac
    simp [hmax, toSpec, toErr, Except.map]
  rename_i hle
  have hmax : ¬ max_payload.val < plen := by rw [← hplv]; scalar_tac
  simp only [hmax, ite_false]
  -- payload
  step with Cursor.take.spec as ⟨o9, c10, hinv10, hbuf10, hs10⟩
  rw [hr9, hplv] at hs10
  rcases h10 : Codec.take plen r9 with _ | ⟨payload, r10⟩
  · simp only [h10] at hs10
    obtain ⟨rfl, rfl⟩ := hs10
    simp [toSpec, toErr, Except.map]
  simp only [h10] at hs10 ⊢
  obtain ⟨⟨s9, rfl, hsl10⟩, hr10⟩ := hs10
  simp only []
  -- auth
  step with Cursor.bytes16.spec as ⟨o10, c11, hinv11, hbuf11, hs11⟩
  rw [hr10] at hs11
  rcases h11 : Codec.bytes16 r10 with _ | ⟨auth, r11⟩
  · simp only [h11] at hs11
    subst hs11
    simp [toSpec, toErr, Except.map]
  simp only [h11] at hs11 ⊢
  obtain ⟨⟨a, rfl, ha⟩, hr11⟩ := hs11
  simp only []
  -- nothing may be left
  step with Cursor.remaining.spec as ⟨i4, hi4⟩
  rw [hr11] at hi4
  split
  · rename_i hne
    simp at hne
    have hend : r11 ≠ [] := by
      intro h0
      rw [h0] at hi4
      exact hne (by simpa using hi4)
    simp [hend, toSpec, toErr, Except.map]
  rename_i he
  simp at he
  have hend : r11 = [] := by
    apply List.eq_nil_of_length_eq_zero
    rw [← hi4, he]
  simp only [hend, not_true_eq_false, ite_false, WP.spec_ok, toSpec, Except.map, summary,
    Except.ok.injEq, Prod.mk.injEq]
  refine ⟨hv3, hv5, hv6, hv7, ?_, ?_⟩
  · rw [hplv, (Codec.take_eq_some h10).2]
  · rw [← ha]
    simp

theorem bytesOf_lt (l : List U8) : ∀ b ∈ bytesOf l, b < 256 := by
  intro b hb
  simp only [bytesOf, List.mem_map] at hb
  obtain ⟨x, -, rfl⟩ := hb
  scalar_tac

/-- A program that meets a specification returns a value (it does not panic and
does not loop), and the value satisfies the specification. -/
theorem spec_returns {α : Type} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ r, m = ok r ∧ p r := by
  cases m with
  | ret r => exact ⟨r, rfl, WP.spec_ok r |>.mp h⟩
  | vis e k => exact absurd h (by simp)
  | div => exact absurd h (by simp)

/-- **The parser never panics**: for any input bytes and any limit it returns a value. -/
theorem parse_envelope.never_panics (bytes : Slice U8) (max_payload : Usize) :
    ∃ r, ome_arith.parse_envelope bytes max_payload = ok r := by
  obtain ⟨r, hr, -⟩ := spec_returns (parse_envelope.spec bytes max_payload)
  exact ⟨r, hr⟩

/-- **An accepted message has exactly the length its header announces**, and its
payload is within the limit. -/
theorem parse_envelope.spec_layout (bytes : Slice U8) (max_payload : Usize) :
    ome_arith.parse_envelope bytes max_payload ⦃ r => ∀ p, r = .Ok p →
      bytes.length = 63 + p.payload_len.val + p.auth_len.val
        ∧ p.payload_len.val ≤ max_payload.val ⦄ := by
  apply WP.spec_mono (parse_envelope.spec bytes max_payload)
  intro r hr p hp
  subst hp
  simp only [toSpec] at hr
  rcases hd : Codec.decode (bytesOf bytes.val) max_payload.val with err | e
  · rw [hd] at hr
    simp [Except.map] at hr
  · rw [hd] at hr
    simp only [Except.map, Except.ok.injEq, summary, Prod.mk.injEq] at hr
    obtain ⟨-, -, hmax, hlen, -⟩ := Codec.decode_layout _ (bytesOf_lt _) _ e hd
    simp only [bytesOf_length] at hlen
    obtain ⟨-, -, -, -, hp, ha⟩ := hr
    refine ⟨?_, ?_⟩
    · rw [hp, ha]
      exact hlen
    · rw [hp]
      exact hmax

end OmeVerified
