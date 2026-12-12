/-
The first checks on an incoming message (`route`, `plausible_size` in
`crates/ome-arith`), proved equal to the specification in `OmeSpec/Delivery.lean`.

These two functions work on machine integers only (`u8`, `usize`), so there is
no assumption about a field here: the theorems are unconditional, except that
`plausible_size` divides by the tag length and therefore needs it non-zero for
a broadcast.
-/
import OmeArith
import OmeSpec.Delivery

open Aeneas Aeneas.Std Result

namespace OmeVerified

/-- The Rust `Route` and the specification's `Route` are the same three cases. -/
def toRoute : ome_arith.Route → OmeSpec.Route
  | .Drop => .drop
  | .Broadcast => .broadcast
  | .P2p => .p2p

/-- Closes one branch of `route`: compare with the specification case by case. -/
local macro "route_leaf" : tactic =>
  `(tactic| (simp only [WP.spec_ok, toRoute, OmeSpec.route, OmeSpec.broadcastMarker]
             split_ifs <;> first | rfl | (exfalso; scalar_tac) | grind))

/-- `route` never panics and decides exactly as `OmeSpec.route` does. Together
with `OmeSpec.route_p2p_iff` and `OmeSpec.route_broadcast_iff` this says which
envelopes the Rust code lets through. -/
theorem route.spec (n : Usize) (me : U8) (rounds : Usize) (sender dest round : U8) (hb hp : Bool) :
    ome_arith.route n me rounds sender dest round hb hp
      ⦃ r => toRoute r
        = OmeSpec.route n.val me.val rounds.val sender.val dest.val round.val hb hp ⦄ := by
  unfold ome_arith.route
  step as ⟨i, hi⟩
  have hi' : i.val = sender.val := by rw [hi]; exact U8.cast_Usize_val_eq sender
  have hbc : (ome_arith.BROADCAST).val = 255 := by simp [ome_arith.BROADCAST]
  split
  · route_leaf
  split
  · route_leaf
  split
  · route_leaf
  step as ⟨i1, hi1⟩
  have hi1' : i1.val = round.val := by rw [hi1]; exact U8.cast_Usize_val_eq round
  split
  · route_leaf
  split
  · split <;> route_leaf
  · split
    · route_leaf
    · split <;> route_leaf

/-- Closes one branch of `plausible_size`. -/
local macro "size_leaf" : tactic =>
  `(tactic| (simp only [WP.spec_ok, OmeSpec.plausibleSize]
             rw [Bool.eq_iff_iff]
             simp [*]
             scalar_tac))

/-- `plausible_size` decides exactly as `OmeSpec.plausibleSize` does, and does
not panic as long as the tag length is not zero when a broadcast is checked
(the Rust code divides by it; the caller passes the constant `TAG_LEN`, 16). -/
theorem plausible_size.spec (broadcast : Bool)
    (n tag_len expected_len payload_len auth_len : Usize)
    (htag : broadcast = true → tag_len.val ≠ 0) :
    ome_arith.plausible_size broadcast n tag_len expected_len payload_len auth_len
      ⦃ b => b = OmeSpec.plausibleSize broadcast n.val tag_len.val expected_len.val
        payload_len.val auth_len.val ⦄ := by
  unfold ome_arith.plausible_size
  split
  · rename_i hb
    have htag' := htag hb
    step as ⟨i, hi⟩
    split
    · step as ⟨i1, hi1⟩
      split <;> size_leaf
    · size_leaf
  · split
    · split
      · step as ⟨i, hi⟩
        simp only [OmeSpec.plausibleSize]
        rw [Bool.eq_iff_iff]
        simp [*]
        scalar_tac
      · size_leaf
    · size_leaf

end OmeVerified
