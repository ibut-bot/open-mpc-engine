/-
What the Rust `parse_envelope` accepts, said in terms of the envelope itself.

`Codec.lean` proves that the Rust parser decides exactly as the specification's
decoder (`parse_envelope.spec`), and that an accepted message has the announced
length (`parse_envelope.spec_layout`). The Rust parser returns only the header
fields and two lengths (`EnvelopeParts`); the caller, `Envelope::decode` in
`crates/ome-core/src/envelope.rs`, then copies the four variable fields out of
the input at fixed offsets:

    psid    = bytes[6..38]            attempt = bytes[41..57]
    payload = bytes[61..61+payload_len]
    auth    = bytes[63+payload_len..]

`envelopeAt` is that envelope: the header fields the parser returned plus the
four ranges. The theorems (no assumption about the input, no `FieldSpec`):

  `parse_envelope.accepted_is_encoding`  if the Rust parser accepts, then the
                         input is byte for byte the encoding of `envelopeAt`:
                         the ranges above are the right ones, and nothing in
                         the input is ignored
  `parse_envelope.accepts_encoding`      the Rust parser accepts the encoding
                         of every envelope (with a 32-byte setup id, a 16-byte
                         attempt and a payload within the limit) and
                         `envelopeAt` gives that envelope back
  `parse_envelope.injective`             two inputs that are accepted and give
                         the same envelope are the same bytes

Not covered: that `Envelope::decode` copies exactly these four ranges (four
lines of Rust that are not translated), and `Envelope::encode`.
-/
import OmeVerified.Codec

open Aeneas Aeneas.Std Result
open OmeSpec

namespace OmeVerified

/-- The envelope that `Envelope::decode` (`ome-core/src/envelope.rs`) builds
from the input bytes `b` and the parser's result `p`: the header fields from
`p`, the four variable fields copied from fixed offsets of the input. -/
def envelopeAt (b : List ℕ) (p : ome_arith.EnvelopeParts) : Codec.Envelope where
  kind := p.kind.val
  psid := (b.drop 6).take 32
  round := p.round.val
  sender := p.from.val
  dest := p.to.val
  attempt := (b.drop 41).take 16
  payload := (b.drop 61).take p.payload_len.val
  auth := b.drop (63 + p.payload_len.val)

/-- **An accepted message is the encoding of the envelope read at the fixed
offsets.** If the Rust parser returns `Ok p` for some bytes, the specification's
decoder returns `envelopeAt bytes p`, and encoding that envelope gives exactly
the input bytes. -/
theorem parse_envelope.accepted_is_encoding (bytes : Slice U8) (max_payload : Usize) :
    ome_arith.parse_envelope bytes max_payload ⦃ r => ∀ p, r = .Ok p →
      Codec.decode (bytesOf bytes.val) max_payload.val
          = .ok (envelopeAt (bytesOf bytes.val) p)
        ∧ Codec.encode (envelopeAt (bytesOf bytes.val) p) = bytesOf bytes.val ⦄ := by
  apply WP.spec_mono (parse_envelope.spec bytes max_payload)
  intro r hr p hp
  subst hp
  simp only [toSpec] at hr
  rcases hd : Codec.decode (bytesOf bytes.val) max_payload.val with err | e
  · rw [hd] at hr
    simp [Except.map] at hr
  · rw [hd] at hr
    simp only [Except.map, Except.ok.injEq, summary, Prod.mk.injEq] at hr
    obtain ⟨hk, hro, hs, hde, hp, -⟩ := hr
    obtain ⟨-, -, -, -, hpsid, hatt, hpay, hauth⟩ :=
      Codec.decode_layout _ (bytesOf_lt _) _ e hd
    have he : e = envelopeAt (bytesOf bytes.val) p := by
      cases e
      simp only [envelopeAt, Codec.Envelope.mk.injEq]
      simp only at hk hro hs hde hp hpsid hatt hpay hauth
      rw [hp]
      exact ⟨hk.symm, hpsid, hro.symm, hs.symm, hde.symm, hatt, hpay, hauth⟩
    rw [← he]
    exact ⟨rfl, Codec.encode_decode _ (bytesOf_lt _) _ e hd⟩

/-- **The Rust parser accepts every encoded envelope and gives it back.** For
an envelope with a 32-byte setup id, a 16-byte attempt and a payload within the
limit: on the bytes of its encoding the parser returns `Ok p`, and the envelope
read at the fixed offsets is the one that was encoded. -/
theorem parse_envelope.accepts_encoding (bytes : Slice U8) (max_payload : Usize)
    (e : Codec.Envelope) (hpsid : e.psid.length = 32) (hatt : e.attempt.length = 16)
    (hmax : e.payload.length ≤ max_payload.val)
    (hb : bytesOf bytes.val = Codec.encode e) :
    ome_arith.parse_envelope bytes max_payload ⦃ r =>
      ∃ p, r = .Ok p ∧ envelopeAt (bytesOf bytes.val) p = e ⦄ := by
  have hdec := Codec.decode_encode e max_payload.val hpsid hatt hmax
  obtain ⟨r, hr, hspec⟩ := spec_returns (parse_envelope.spec bytes max_payload)
  have hacc := parse_envelope.accepted_is_encoding bytes max_payload
  rw [hr, WP.spec_ok] at hacc
  rw [hr]
  simp only [WP.spec_ok]
  rw [hb, hdec] at hspec
  cases r with
  | Err err => simp [toSpec, Except.map] at hspec
  | Ok p =>
    refine ⟨p, rfl, ?_⟩
    have h := (hacc p rfl).1
    rw [hb, hdec] at h
    rw [hb]
    exact (Except.ok.inj h).symm

/-- A list of Rust bytes is determined by its list of numbers. -/
theorem bytesOf_injective : Function.Injective bytesOf := by
  intro a b h
  unfold bytesOf at h
  exact List.map_injective_iff.mpr (fun x y hxy => UScalar.eq_of_val_eq hxy) h

/-- **No two different messages are accepted as the same envelope.** -/
theorem parse_envelope.injective (bytes₁ bytes₂ : Slice U8) (max₁ max₂ : Usize)
    (p₁ p₂ : ome_arith.EnvelopeParts)
    (h₁ : ome_arith.parse_envelope bytes₁ max₁ = ok (.Ok p₁))
    (h₂ : ome_arith.parse_envelope bytes₂ max₂ = ok (.Ok p₂))
    (he : envelopeAt (bytesOf bytes₁.val) p₁ = envelopeAt (bytesOf bytes₂.val) p₂) :
    bytes₁.val = bytes₂.val := by
  have a₁ := parse_envelope.accepted_is_encoding bytes₁ max₁
  have a₂ := parse_envelope.accepted_is_encoding bytes₂ max₂
  rw [h₁, WP.spec_ok] at a₁
  rw [h₂, WP.spec_ok] at a₂
  apply bytesOf_injective
  rw [← (a₁ p₁ rfl).2, ← (a₂ p₂ rfl).2, he]

end OmeVerified
