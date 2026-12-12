/-
What the proofs in this directory assume about the Rust type that plays the
field (`F: Field` in `crates/ome-arith`).

The Rust functions are generic: they work for any type with the seven
operations of the `Field` trait. Aeneas translates the trait to the structure
`ome_arith.Field F`, a record of seven Lean functions that may fail (`Result`).
`FieldSpec inst K toK` says that this record really is a field: every element
`a : F` stands for an element `toK a` of a mathematical field `K`, and each
operation returns, without panicking, the element that stands for the result of
the same operation in `K`.

For the type used in production (`k256::Scalar`, glue in
`crates/ome-arith/src/k256_impl.rs`) this statement is NOT proved here. It is
the remaining assumption about the `k256` crate.
-/
import OmeArith
import Mathlib.Algebra.Field.Basic

open Aeneas Aeneas.Std Result

namespace OmeVerified

/-- The Rust `Field` implementation `inst` behaves like the field `K`, read through `toK`. -/
structure FieldSpec {F : Type} (inst : ome_arith.Field F) (K : Type) [Field K] (toK : F → K) : Prop where
  zero : inst.zero ⦃ z => toK z = 0 ⦄
  one : inst.one ⦃ o => toK o = 1 ⦄
  from_u64 : ∀ v : U64, inst.from_u64 v ⦃ x => toK x = ((v.val : ℕ) : K) ⦄
  add : ∀ a b : F, inst.add a b ⦃ c => toK c = toK a + toK b ⦄
  sub : ∀ a b : F, inst.sub a b ⦃ c => toK c = toK a - toK b ⦄
  mul : ∀ a b : F, inst.mul a b ⦃ c => toK c = toK a * toK b ⦄
  /-- `invert` returns nothing exactly for zero, and the inverse otherwise. -/
  invert : ∀ a : F, inst.invert a ⦃ o =>
    match o with
    | none => toK a = 0
    | some b => toK a ≠ 0 ∧ toK b = (toK a)⁻¹ ⦄

end OmeVerified
