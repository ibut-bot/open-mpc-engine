/-
First delivery checks on an incoming message (spec 00 §5, rules 1–3), judged
by the header alone, and the size check.

Executable definitions mirror `crates/ome-arith/src/lib.rs`:
  `route`          ↔ `route`
  `plausibleSize`  ↔ `plausible_size`

The definitions follow the Rust code branch by branch, so that the two can be
proved equal mechanically. What the checks MEAN is stated separately, as
theorems about the definitions (`route_p2p_iff`, `route_broadcast_iff`,
`plausibleSize_broadcast_iff`, `plausibleSize_p2p_iff`).
-/
import Mathlib.Tactic.SplitIfs
import Mathlib.Tactic.Tauto

namespace OmeSpec

/-- What the delivery layer does with an envelope. -/
inductive Route
  | drop
  | broadcast
  | p2p
deriving DecidableEq, Repr

/-- The receiver field of a broadcast envelope. -/
def broadcastMarker : Nat := 0xFF

/-- Decision on the header fields of an envelope whose kind and setup id match.
`n` parties, we are `me`, the protocol has `rounds` rounds. -/
def route (n me rounds sender to round : Nat) (hasBroadcast hasP2p : Bool) : Route :=
  if n ≤ sender ∨ sender = me then .drop
  else if round = 0 ∨ rounds < round then .drop
  else if to = broadcastMarker then (if hasBroadcast then .broadcast else .drop)
  else if to ≠ me ∨ hasP2p = false then .drop
  else .p2p

/-- A point-to-point message is accepted exactly when: the sender is another
party of the session, the round exists, the message is addressed to us, and the
round has point-to-point messages. -/
theorem route_p2p_iff (n me rounds sender to round : Nat) (hb hp : Bool) :
    route n me rounds sender to round hb hp = .p2p ↔
      sender < n ∧ sender ≠ me ∧ 1 ≤ round ∧ round ≤ rounds ∧ to = me ∧ to ≠ broadcastMarker ∧ hp = true := by
  unfold route broadcastMarker
  split_ifs <;> simp_all <;> first | omega | (intros; simp_all)

/-- A broadcast is accepted exactly when: the sender is another party of the
session, the round exists and has a broadcast message. -/
theorem route_broadcast_iff (n me rounds sender to round : Nat) (hb hp : Bool) :
    route n me rounds sender to round hb hp = .broadcast ↔
      sender < n ∧ sender ≠ me ∧ 1 ≤ round ∧ round ≤ rounds ∧ to = broadcastMarker ∧ hb = true := by
  unfold route broadcastMarker
  split_ifs <;> simp_all <;> omega

/-- Nothing in our own name, and nothing from outside the session, gets past. -/
theorem route_drops_self_and_strangers (n me rounds sender to round : Nat) (hb hp : Bool)
    (h : sender = me ∨ n ≤ sender) : route n me rounds sender to round hb hp = .drop := by
  unfold route
  rw [ite_eq_left_of_eq_true _ _ (eq_true (by tauto))]

/-- Would an honest sender's message have this size? Written, like the Rust,
without multiplication or addition, so nothing can overflow there. -/
def plausibleSize (broadcast : Bool) (n tagLen expected payloadLen authLen : Nat) : Bool :=
  if broadcast then
    authLen / tagLen == n && authLen % tagLen == 0 && payloadLen == expected
  else
    authLen == 0 && decide (tagLen ≤ payloadLen) && payloadLen - tagLen == expected

/-- A broadcast has the right size exactly when it carries one tag per party
and a payload of the expected length. -/
theorem plausibleSize_broadcast_iff (n tagLen expected payloadLen authLen : Nat) (ht : 0 < tagLen) :
    plausibleSize true n tagLen expected payloadLen authLen = true ↔
      authLen = n * tagLen ∧ payloadLen = expected := by
  simp only [plausibleSize, ite_true, Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨⟨hdiv, hmod⟩, hp⟩
    refine ⟨?_, hp⟩
    have := Nat.div_add_mod authLen tagLen
    rw [hdiv, hmod, Nat.add_zero, Nat.mul_comm] at this
    exact this.symm
  · rintro ⟨ha, hp⟩
    refine ⟨⟨?_, ?_⟩, hp⟩
    · rw [ha, Nat.mul_div_cancel _ ht]
    · rw [ha, Nat.mul_mod_left]

/-- A point-to-point message has the right size exactly when it has no separate
tags and its payload is the expected plaintext length plus one tag. -/
theorem plausibleSize_p2p_iff (n tagLen expected payloadLen authLen : Nat) :
    plausibleSize false n tagLen expected payloadLen authLen = true ↔
      authLen = 0 ∧ payloadLen = expected + tagLen := by
  simp only [plausibleSize, Bool.false_eq_true, ite_false, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
  omega

end OmeSpec
