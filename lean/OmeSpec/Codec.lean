/-
The byte reader and the message envelope (spec 00 §2 and §4).

Bytes are natural numbers below 256; a reader is the list of bytes not read yet.

Executable definitions:
  `take`, `readU8`, `readU16`, `readU32`, `bytes16`, `bytes32`
        ↔ the methods of `ome_arith::Cursor` (the reader under every decoder)
  `beU16`, `beU32`  ↔ `ome_arith::be_u16`, `be_u32` (used by the writer)
  `decode`          ↔ `Envelope::decode` (`ome_arith::parse_envelope` does the
                      structural part, `ome-core/src/envelope.rs` copies the
                      four ranges that `decode_layout` names)
  `encode`          ↔ `Envelope::encode`

Main results:
  `decode_encode`   decoding an encoded envelope gives the envelope back
  `encode_decode`   whatever decodes was the encoding of what came out: no two
                    different byte strings decode to the same envelope
  `decode_layout`   where the parts of an accepted message are, and that the
                    message has exactly the length the layout says
  `readU16_beU16`, `readU32_beU32`   reading a written integer gives it back
-/
import Mathlib.Data.List.Basic
import Mathlib.Tactic.Ring
import Mathlib.Tactic.SplitIfs

namespace OmeSpec.Codec

abbrev Bytes := List ℕ

/-! ## Integers -/

/-- Big-endian bytes of a 16-bit value. -/
def beU16 (v : ℕ) : Bytes := [v / 256, v % 256]

/-- Big-endian bytes of a 32-bit value. -/
def beU32 (v : ℕ) : Bytes := [v / 16777216, v / 65536 % 256, v / 256 % 256, v % 256]

theorem beU16_of_bytes (b0 b1 : ℕ) (h1 : b1 < 256) : beU16 (b0 * 256 + b1) = [b0, b1] := by
  simp only [beU16, List.cons.injEq, and_true]
  omega

theorem beU32_of_bytes (b0 b1 b2 b3 : ℕ) (h1 : b1 < 256) (h2 : b2 < 256) (h3 : b3 < 256) :
    beU32 (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3) = [b0, b1, b2, b3] := by
  simp only [beU32, List.cons.injEq, and_true]
  omega

/-! ## The reader -/

/-- Read `n` bytes: those bytes and the rest, or nothing if fewer than `n` are left. -/
def take (n : ℕ) (rest : Bytes) : Option (Bytes × Bytes) :=
  if n ≤ rest.length then some (rest.take n, rest.drop n) else none

def readU8 (rest : Bytes) : Option (ℕ × Bytes) :=
  match take 1 rest with
  | none => none
  | some (b, r) => some (b.getD 0 0, r)

/-- Big-endian. -/
def readU16 (rest : Bytes) : Option (ℕ × Bytes) :=
  match take 2 rest with
  | none => none
  | some (b, r) => some (b.getD 0 0 * 256 + b.getD 1 0, r)

/-- Big-endian. -/
def readU32 (rest : Bytes) : Option (ℕ × Bytes) :=
  match take 4 rest with
  | none => none
  | some (b, r) => some (b.getD 0 0 * 16777216 + b.getD 1 0 * 65536 + b.getD 2 0 * 256 + b.getD 3 0, r)

/-- `u16 length ‖ bytes`. -/
def bytes16 (rest : Bytes) : Option (Bytes × Bytes) :=
  match readU16 rest with
  | none => none
  | some (n, r) => take n r

/-- `u32 length ‖ bytes`. -/
def bytes32 (rest : Bytes) : Option (Bytes × Bytes) :=
  match readU32 rest with
  | none => none
  | some (n, r) => take n r

theorem take_eq_some {n : ℕ} {rest x r : Bytes} (h : take n rest = some (x, r)) :
    rest = x ++ r ∧ x.length = n := by
  simp only [take] at h
  split_ifs at h with hn
  simp only [Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨rfl, rfl⟩ := h
  exact ⟨(List.take_append_drop n rest).symm, by simp [hn]⟩

theorem take_append (a b : Bytes) (n : ℕ) (h : a.length = n) : take n (a ++ b) = some (a, b) := by
  subst h
  simp [take]

theorem readU8_cons (b : ℕ) (r : Bytes) : readU8 (b :: r) = some (b, r) := by
  simp [readU8, take]

theorem readU8_eq_some {rest r : Bytes} {b : ℕ} (h : readU8 rest = some (b, r)) : rest = b :: r := by
  cases rest with
  | nil => simp [readU8, take] at h
  | cons a as =>
    rw [readU8_cons] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    rw [h.1, h.2]

theorem readU16_cons (b0 b1 : ℕ) (r : Bytes) : readU16 (b0 :: b1 :: r) = some (b0 * 256 + b1, r) := by
  simp [readU16, take]

theorem readU16_eq_some {rest r : Bytes} {v : ℕ} (h : readU16 rest = some (v, r)) :
    ∃ b0 b1, rest = b0 :: b1 :: r ∧ v = b0 * 256 + b1 := by
  match rest, h with
  | [], h => simp [readU16, take] at h
  | [_], h => simp [readU16, take] at h
  | b0 :: b1 :: as, h =>
    rw [readU16_cons] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    exact ⟨b0, b1, by rw [h.2], h.1.symm⟩

theorem readU32_cons (b0 b1 b2 b3 : ℕ) (r : Bytes) :
    readU32 (b0 :: b1 :: b2 :: b3 :: r) = some (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3, r) := by
  simp [readU32, take]

theorem readU32_eq_some {rest r : Bytes} {v : ℕ} (h : readU32 rest = some (v, r)) :
    ∃ b0 b1 b2 b3, rest = b0 :: b1 :: b2 :: b3 :: r ∧ v = b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 := by
  match rest, h with
  | [], h => simp [readU32, take] at h
  | [_], h => simp [readU32, take] at h
  | [_, _], h => simp [readU32, take] at h
  | [_, _, _], h => simp [readU32, take] at h
  | b0 :: b1 :: b2 :: b3 :: as, h =>
    rw [readU32_cons] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    exact ⟨b0, b1, b2, b3, by rw [h.2], h.1.symm⟩

/-- **Reading a written 16-bit integer gives it back.** -/
theorem readU16_beU16 (v : ℕ) (r : Bytes) : readU16 (beU16 v ++ r) = some (v, r) := by
  simp only [beU16, List.cons_append, List.nil_append, readU16_cons, Option.some.injEq, Prod.mk.injEq,
    and_true]
  omega

/-- **Reading a written 32-bit integer gives it back.** -/
theorem readU32_beU32 (v : ℕ) (r : Bytes) : readU32 (beU32 v ++ r) = some (v, r) := by
  simp only [beU32, List.cons_append, List.nil_append, readU32_cons, Option.some.injEq, Prod.mk.injEq,
    and_true]
  omega

/-- **Reading a written length-prefixed string gives it back.** -/
theorem bytes16_append (a r : Bytes) : bytes16 (beU16 a.length ++ a ++ r) = some (a, r) := by
  rw [List.append_assoc, bytes16, readU16_beU16]
  exact take_append a r _ rfl

theorem bytes16_eq_some {rest a r : Bytes} (h : bytes16 rest = some (a, r)) :
    ∃ b0 b1, rest = b0 :: b1 :: (a ++ r) ∧ a.length = b0 * 256 + b1 := by
  simp only [bytes16] at h
  rcases h1 : readU16 rest with _ | ⟨n, r1⟩
  · simp [h1] at h
  simp only [h1] at h
  obtain ⟨b0, b1, hrest, hn⟩ := readU16_eq_some h1
  obtain ⟨hr1, hlen⟩ := take_eq_some h
  exact ⟨b0, b1, by rw [hrest, hr1], by rw [hlen, hn]⟩

/-! ## The message envelope -/

/-- A message as it travels (spec 00 §4). -/
structure Envelope where
  kind : ℕ
  psid : Bytes
  round : ℕ
  sender : ℕ
  dest : ℕ
  attempt : Bytes
  payload : Bytes
  auth : Bytes
deriving DecidableEq, Repr

/-- Why bytes are not an envelope. -/
inductive ParseError where
  | truncated
  | wrongMagic
  | unsupportedVersion
  | payloadTooLarge
  | trailingBytes
deriving DecidableEq, Repr

/-- `"OMEM"` -/
def magic : Bytes := [0x4F, 0x4D, 0x45, 0x4D]

/-- `"OMEM" ‖ 0 ‖ kind ‖ psid:[32] ‖ round ‖ from ‖ to ‖ attempt:[16] ‖
payload_len:u32 ‖ payload ‖ auth_len:u16 ‖ auth` -/
def encode (e : Envelope) : Bytes :=
  magic ++ (0 :: e.kind :: (e.psid ++ (e.round :: e.sender :: e.dest :: (e.attempt ++
    (beU32 e.payload.length ++ (e.payload ++ (beU16 e.auth.length ++ e.auth)))))))

/-- Structural parse of an envelope, in the order the Rust code does it. -/
def decode (bytes : Bytes) (maxPayload : ℕ) : Except ParseError Envelope :=
  match take 4 bytes with
  | none => .error .truncated
  | some (m, r1) =>
  if m ≠ magic then .error .wrongMagic else
  match readU8 r1 with
  | none => .error .truncated
  | some (ver, r2) =>
  if ver ≠ 0 then .error .unsupportedVersion else
  match readU8 r2 with
  | none => .error .truncated
  | some (kind, r3) =>
  match take 32 r3 with
  | none => .error .truncated
  | some (psid, r4) =>
  match readU8 r4 with
  | none => .error .truncated
  | some (round, r5) =>
  match readU8 r5 with
  | none => .error .truncated
  | some (sender, r6) =>
  match readU8 r6 with
  | none => .error .truncated
  | some (dest, r7) =>
  match take 16 r7 with
  | none => .error .truncated
  | some (attempt, r8) =>
  match readU32 r8 with
  | none => .error .truncated
  | some (plen, r9) =>
  if maxPayload < plen then .error .payloadTooLarge else
  match take plen r9 with
  | none => .error .truncated
  | some (payload, r10) =>
  match bytes16 r10 with
  | none => .error .truncated
  | some (auth, r11) =>
  if r11 ≠ [] then .error .trailingBytes else
  .ok ⟨kind, psid, round, sender, dest, attempt, payload, auth⟩

/-- **Decoding an encoded envelope gives the envelope back**, for every
envelope with a 32-byte setup id, a 16-byte attempt id and a payload within
the limit. -/
theorem decode_encode (e : Envelope) (maxPayload : ℕ)
    (hpsid : e.psid.length = 32) (hatt : e.attempt.length = 16)
    (hmax : e.payload.length ≤ maxPayload) :
    decode (encode e) maxPayload = .ok e := by
  have hm : take 4 (magic ++ (0 :: e.kind :: (e.psid ++ (e.round :: e.sender :: e.dest :: (e.attempt ++
      (beU32 e.payload.length ++ (e.payload ++ (beU16 e.auth.length ++ e.auth))))))))
      = some (magic, _) := take_append _ _ 4 rfl
  have hb16 : bytes16 (beU16 e.auth.length ++ e.auth) = some (e.auth, []) := by
    simpa using bytes16_append e.auth []
  simp only [decode, encode, hm, readU8_cons, take_append _ _ 32 hpsid, take_append _ _ 16 hatt,
    readU32_beU32, take_append _ _ e.payload.length rfl, hb16, ne_eq, not_true_eq_false,
    ite_false, not_lt.mpr hmax]

/-- **Whatever decodes is the encoding of what came out.** So the decoder
accepts only byte strings of the documented layout, and no two different byte
strings decode to the same envelope. -/
theorem encode_decode (bytes : Bytes) (hb : ∀ b ∈ bytes, b < 256) (maxPayload : ℕ) (e : Envelope)
    (h : decode bytes maxPayload = .ok e) : encode e = bytes := by
  unfold decode at h
  rcases h1 : take 4 bytes with _ | ⟨m, r1⟩
  · simp [h1] at h
  simp only [h1] at h
  by_cases hm : m = magic
  swap
  · simp [hm] at h
  simp only [hm, ne_eq, not_true_eq_false, ite_false] at h
  rcases h2 : readU8 r1 with _ | ⟨ver, r2⟩
  · simp [h2] at h
  simp only [h2] at h
  by_cases hver : ver = 0
  swap
  · simp [hver] at h
  simp only [hver, not_true_eq_false, ite_false] at h
  rcases h3 : readU8 r2 with _ | ⟨kind, r3⟩
  · simp [h3] at h
  simp only [h3] at h
  rcases h4 : take 32 r3 with _ | ⟨psid, r4⟩
  · simp [h4] at h
  simp only [h4] at h
  rcases h5 : readU8 r4 with _ | ⟨round, r5⟩
  · simp [h5] at h
  simp only [h5] at h
  rcases h6 : readU8 r5 with _ | ⟨sender, r6⟩
  · simp [h6] at h
  simp only [h6] at h
  rcases h7 : readU8 r6 with _ | ⟨dest, r7⟩
  · simp [h7] at h
  simp only [h7] at h
  rcases h8 : take 16 r7 with _ | ⟨attempt, r8⟩
  · simp [h8] at h
  simp only [h8] at h
  rcases h9 : readU32 r8 with _ | ⟨plen, r9⟩
  · simp [h9] at h
  simp only [h9] at h
  by_cases hmax : maxPayload < plen
  · simp [hmax] at h
  simp only [hmax, ite_false] at h
  rcases h10 : take plen r9 with _ | ⟨payload, r10⟩
  · simp [h10] at h
  simp only [h10] at h
  rcases h11 : bytes16 r10 with _ | ⟨auth, r11⟩
  · simp [h11] at h
  simp only [h11] at h
  by_cases hend : r11 = []
  swap
  · simp [hend] at h
  simp only [hend, not_true_eq_false, ite_false, Except.ok.injEq] at h
  -- Put the pieces back together.
  obtain ⟨hbytes, -⟩ := take_eq_some h1
  have hr1 := readU8_eq_some h2
  have hr2 := readU8_eq_some h3
  obtain ⟨hr3, -⟩ := take_eq_some h4
  have hr4 := readU8_eq_some h5
  have hr5 := readU8_eq_some h6
  have hr6 := readU8_eq_some h7
  obtain ⟨hr7, -⟩ := take_eq_some h8
  obtain ⟨b0, b1, b2, b3, hr8, hplen⟩ := readU32_eq_some h9
  obtain ⟨hr9, hpl⟩ := take_eq_some h10
  obtain ⟨c0, c1, hr10, hal⟩ := bytes16_eq_some h11
  subst hend hr10 hr9 hr8 hr7 hr6 hr5 hr4 hr3 hr2 hr1 hm hver
  subst hbytes
  have hmem : ∀ b, b ∈ [b1, b2, b3, c1] → b < 256 := by
    intro b hb'
    apply hb
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb'
    simp only [List.mem_append, List.mem_cons]
    rcases hb' with rfl | rfl | rfl | rfl <;> simp
  have e32 := beU32_of_bytes b0 b1 b2 b3 (hmem b1 (by simp)) (hmem b2 (by simp)) (hmem b3 (by simp))
  have e16 := beU16_of_bytes c0 c1 (hmem c1 (by simp))
  rw [← h]
  simp only [encode, hpl, hplen, e32, hal, e16, List.append_nil, List.cons_append, List.nil_append]

/-- **The layout of an accepted message.** If `decode` succeeds, the message is
exactly `63 + payload + auth` bytes long, the payload is within the limit, and
the four variable parts sit at the fixed places from which the Rust code
copies them. -/
theorem decode_layout (bytes : Bytes) (hb : ∀ b ∈ bytes, b < 256) (maxPayload : ℕ) (e : Envelope)
    (h : decode bytes maxPayload = .ok e) :
    e.psid.length = 32 ∧ e.attempt.length = 16 ∧ e.payload.length ≤ maxPayload ∧
    bytes.length = 63 + e.payload.length + e.auth.length ∧
    e.psid = (bytes.drop 6).take 32 ∧
    e.attempt = (bytes.drop 41).take 16 ∧
    e.payload = (bytes.drop 61).take e.payload.length ∧
    e.auth = bytes.drop (63 + e.payload.length) := by
  have henc := encode_decode bytes hb maxPayload e h
  -- The three length facts come from the decoder itself.
  have hlens : e.psid.length = 32 ∧ e.attempt.length = 16 ∧ e.payload.length ≤ maxPayload := by
    unfold decode at h
    rcases h1 : take 4 bytes with _ | ⟨m, r1⟩
    · simp [h1] at h
    simp only [h1] at h
    by_cases hm : m = magic
    swap
    · simp [hm] at h
    simp only [hm, ne_eq, not_true_eq_false, ite_false] at h
    rcases h2 : readU8 r1 with _ | ⟨ver, r2⟩
    · simp [h2] at h
    simp only [h2] at h
    by_cases hver : ver = 0
    swap
    · simp [hver] at h
    simp only [hver, not_true_eq_false, ite_false] at h
    rcases h3 : readU8 r2 with _ | ⟨kind, r3⟩
    · simp [h3] at h
    simp only [h3] at h
    rcases h4 : take 32 r3 with _ | ⟨psid, r4⟩
    · simp [h4] at h
    simp only [h4] at h
    rcases h5 : readU8 r4 with _ | ⟨round, r5⟩
    · simp [h5] at h
    simp only [h5] at h
    rcases h6 : readU8 r5 with _ | ⟨sender, r6⟩
    · simp [h6] at h
    simp only [h6] at h
    rcases h7 : readU8 r6 with _ | ⟨dest, r7⟩
    · simp [h7] at h
    simp only [h7] at h
    rcases h8 : take 16 r7 with _ | ⟨attempt, r8⟩
    · simp [h8] at h
    simp only [h8] at h
    rcases h9 : readU32 r8 with _ | ⟨plen, r9⟩
    · simp [h9] at h
    simp only [h9] at h
    by_cases hmax : maxPayload < plen
    · simp [hmax] at h
    simp only [hmax, ite_false] at h
    rcases h10 : take plen r9 with _ | ⟨payload, r10⟩
    · simp [h10] at h
    simp only [h10] at h
    rcases h11 : bytes16 r10 with _ | ⟨auth, r11⟩
    · simp [h11] at h
    simp only [h11] at h
    by_cases hend : r11 = []
    swap
    · simp [hend] at h
    simp only [hend, not_true_eq_false, ite_false, Except.ok.injEq] at h
    rw [← h]
    exact ⟨(take_eq_some h4).2, (take_eq_some h8).2, by rw [(take_eq_some h10).2]; omega⟩
  obtain ⟨hpsid, hatt, hmax⟩ := hlens
  refine ⟨hpsid, hatt, hmax, ?_, ?_, ?_, ?_, ?_⟩
  all_goals rw [← henc]
  · simp [encode, magic, beU32, beU16, hpsid, hatt]
    omega
  · have : (magic ++ [0, e.kind]).length = 6 := rfl
    have h' : encode e = (magic ++ [0, e.kind]) ++ (e.psid ++ (e.round :: e.sender :: e.dest ::
        (e.attempt ++ (beU32 e.payload.length ++ (e.payload ++ (beU16 e.auth.length ++ e.auth)))))) := by
      simp [encode]
    rw [h', ← this, List.drop_left, ← hpsid, List.take_left]
  · have : (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest]).length = 41 := by
      simp [magic, hpsid]
    have h' : encode e = (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest]) ++ (e.attempt ++
        (beU32 e.payload.length ++ (e.payload ++ (beU16 e.auth.length ++ e.auth)))) := by
      simp [encode]
    rw [h', ← this, List.drop_left, ← hatt, List.take_left]
  · have : (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest] ++ e.attempt
        ++ beU32 e.payload.length).length = 61 := by
      simp [magic, beU32, hpsid, hatt]
    have h' : encode e = (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest] ++ e.attempt
        ++ beU32 e.payload.length) ++ (e.payload ++ (beU16 e.auth.length ++ e.auth)) := by
      simp [encode]
    rw [h', ← this, List.drop_left, List.take_left]
  · have : (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest] ++ e.attempt
        ++ beU32 e.payload.length ++ e.payload ++ beU16 e.auth.length).length = 63 + e.payload.length := by
      simp [magic, beU32, beU16, hpsid, hatt]
      omega
    have h' : encode e = (magic ++ [0, e.kind] ++ e.psid ++ [e.round, e.sender, e.dest] ++ e.attempt
        ++ beU32 e.payload.length ++ e.payload ++ beU16 e.auth.length) ++ e.auth := by
      simp [encode]
    rw [h', ← this, List.drop_left]

end OmeSpec.Codec
