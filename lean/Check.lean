/-
`lake exe check <vectors file>`

Recomputes, with the Lean specification, every test vector written by the Rust
core (`cargo test -p ome-core --test lean_vectors`) and reports differences.
Line format: `<kind> <inputs…> = <outputs…>`, see `crates/ome-core/tests/lean_vectors.rs`.
-/
import OmeSpec

open OmeSpec OmeSpec.Secp256k1

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

def hexToNat (s : String) : Option Nat :=
  s.toList.foldlM (fun acc c => (hexDigit c).map (acc * 16 + ·)) 0

def natToHex (width : Nat) (n : Nat) : String :=
  let digits := (Nat.toDigits 16 n)
  String.ofList (List.replicate (width - digits.length) '0' ++ digits)

def scalar? (s : String) : Option Fq := (hexToNat s).map fun n => (n : Fq)

def showScalar (k : Fq) : String := natToHex 64 k.val

/-- `b ^ n` by repeated squaring. -/
def powBin (b : Fp) (n : Nat) : Fp :=
  if _h : n = 0 then 1
  else
    let half := powBin b (n / 2)
    if n % 2 = 0 then half * half else half * half * b
termination_by n
decreasing_by omega

/-- Compressed SEC1 point (`02`/`03` then x), or `00` for the identity. -/
def point? (s : String) : Option Point :=
  if s = "00" then some 0
  else if s.length ≠ 66 then none
  else do
    let chars := s.toList
    let pre := String.ofList (chars.take 2)
    let xn ← hexToNat (String.ofList (chars.drop 2))
    if p ≤ xn then none
    if pre != "02" && pre != "03" then none
    let x : Fp := (xn : Fp)
    -- p ≡ 3 (mod 4): a square root of `a` is `a^((p+1)/4)`
    let y0 := powBin (x * x * x + 7) ((p + 1) / 4)
    let wantOdd : Bool := pre == "03"
    let isOdd : Bool := y0.val % 2 == 1
    let y := if isOdd == wantOdd then y0 else -y0
    mkPoint x y

def showPoint : Point → String
  | .zero => "00"
  | .some x y _ => (if y.val % 2 = 1 then "03" else "02") ++ natToHex 64 x.val

def allSome {α : Type} (l : List (Option α)) : Option (List α) := l.mapM id

/-- Splits `xs` into consecutive chunks of length `n`. -/
def chunks {α : Type} (n : Nat) (xs : List α) : List (List α) :=
  if h : n = 0 ∨ xs = [] then [] else xs.take n :: chunks n (xs.drop n)
termination_by xs.length
decreasing_by
  have h1 : n ≠ 0 := fun h0 => h (Or.inl h0)
  have h2 : xs ≠ [] := fun h0 => h (Or.inr h0)
  have : 0 < xs.length := List.length_pos_iff.mpr h2
  simp only [List.length_drop]
  omega

/-- Recomputes one line. `none`: the line could not be parsed. `some (expected, actual)` otherwise. -/
def checkLine (kind : String) (ins outs : List String) : Option (String × String) :=
  let expected := " ".intercalate outs
  match kind, ins with
  | "polyeval", n :: rest => do
    let n ← n.toNat?
    let coeffs ← allSome ((rest.take n).map scalar?)
    let x ← scalar? (← rest[n]?)
    pure (expected, showScalar (polyEval coeffs x))
  | "lagrange", t :: rest => do
    let t ← t.toNat?
    let set ← allSome ((rest.take t).map String.toNat?)
    let i ← (← rest[t]?).toNat?
    -- evaluation point of wire index `i` is `i + 1`
    let xs : List Fq := set.map fun k => ((k + 1 : Nat) : Fq)
    pure (expected, showScalar (lagrangeAtZero xs ((i + 1 : Nat) : Fq)))
  | "reconstruct", _ :: n :: rest => do
    let n ← n.toNat?
    let shares ← allSome ((chunks 2 (rest.take (2 * n))).map fun
      | [i, y] => do pure ((((← i.toNat?) + 1 : Nat) : Fq), ← scalar? y)
      | _ => none)
    pure (expected, showScalar (reconstruct shares))
  | "mulg", [k] => do
    pure (expected, showPoint (mulG (← scalar? k)))
  | "add", [a, b] => do
    pure (expected, showPoint ((← point? a) + (← point? b)))
  | "mul", [k, a] => do
    pure (expected, showPoint (smul (← scalar? k) (← point? a)))
  | "feldman", n :: rest => do
    let n ← n.toNat?
    let commitments ← allSome ((rest.take n).map point?)
    let x ← scalar? (← rest[n]?)
    let share ← scalar? (← rest[n + 1]?)
    pure (expected, showPoint (Secp256k1.commitEval commitments x) ++ " " ++ (if shareIsValid commitments x share then "1" else "0"))
  | "interp", t :: rest => do
    let t ← t.toNat?
    let shares ← allSome ((chunks 2 (rest.take (2 * t))).map fun
      | [i, pt] => do pure ((((← i.toNat?) + 1 : Nat) : Fq), ← point? pt)
      | _ => none)
    pure (expected, showPoint (interpolateAtZero shares))
  | "tweak", [root, delta] => do
    pure (expected, showPoint (tweakKey (← point? root) (← scalar? delta)))
  | "verify", [pk, e, r, s] => do
    pure (expected, if ecdsaVerify (← point? pk) (← scalar? e) (← scalar? r) (← scalar? s) then "1" else "0")
  | "fragment", n :: e :: r :: rI :: skI :: phiI :: rest => do
    let n ← n.toNat?
    let all ← allSome (rest.map scalar?)
    match chunks n all with
    | [psis, cu, cv, du, dv] =>
      let (w, u) := fragment (← scalar? e) (← scalar? r) (← scalar? rI) (← scalar? skI) (← scalar? phiI) psis cu cv du dv
      pure (expected, showScalar w ++ " " ++ showScalar u)
    | _ => none
  | "session", n :: e :: rest => do
    let n ← n.toNat?
    let e ← scalar? e
    let all ← allSome (rest.map scalar?)
    if all.length ≠ 3 * n + 3 * n * n then none
    let rs := all.take n
    let phis := (all.drop n).take n
    let sks := (all.drop (2 * n)).take n
    let mat (k : Nat) : List (List Fq) := chunks n ((all.drop (3 * n + k * n * n)).take (n * n))
    let chi := mat 0
    let cu := mat 1
    let cv := mat 2
    let at2 (m : List (List Fq)) (i j : Nat) : Fq := (m.getD i []).getD j 0
    let idx := List.range n
    let (bigR, r) ← combineInstancePoints (rs.map mulG)
    let fragments := idx.map fun i =>
      let others := idx.filter (· ≠ i)
      fragment e r (rs.getD i 0) (sks.getD i 0) (phis.getD i 0)
        (others.map fun j => phis.getD j 0 - at2 chi j i)
        (others.map fun j => at2 cu i j)
        (others.map fun j => at2 cv i j)
        (others.map fun j => rs.getD j 0 * at2 chi i j - at2 cu j i)
        (others.map fun j => sks.getD j 0 * at2 chi i j - at2 cv j i)
    let pk := mulG sks.sum
    let sig ← assemble pk e bigR r fragments
    -- the theorem `signature_equation` says this must hold; checked here on the data as well
    if sig.s * rs.sum ≠ e + sig.r * sks.sum ∧ (-sig.s) * rs.sum ≠ e + sig.r * sks.sum then none
    pure (expected, showScalar sig.r ++ " " ++ showScalar sig.s ++ " " ++ toString sig.recid)
  | "route", [n, me, rounds, sender, dest, round, hb, hp] => do
    let verdict := route (← n.toNat?) (← me.toNat?) (← rounds.toNat?) (← sender.toNat?) (← dest.toNat?) (← round.toNat?)
      (hb == "1") (hp == "1")
    pure (expected, match verdict with | .drop => "0" | .broadcast => "1" | .p2p => "2")
  | "psize", [b, n, tag, want, payload, auth] => do
    let ok := plausibleSize (b == "1") (← n.toNat?) (← tag.toNat?) (← want.toNat?) (← payload.toNat?) (← auth.toNat?)
    pure (expected, if ok then "1" else "0")
  | "static", [lam, x, delta, designated] => do
    pure (expected, showScalar (staticShare (← scalar? lam) (← scalar? x) (← scalar? delta) (designated == "1")))
  | _, _ => none

def main (args : List String) : IO UInt32 := do
  let some path := args.head? | do
    IO.eprintln "usage: check <vectors file>"
    return 2
  let lines := (← IO.FS.lines path).toList.filter (· ≠ "")
  let mut counts : Std.HashMap String (Nat × Nat) := {}
  let mut failures := 0
  for line in lines do
    let words := line.splitOn " " |>.filter (· ≠ "")
    let kind := words.headD ""
    let rest := words.drop 1
    let ins := rest.takeWhile (· ≠ "=")
    let outs := (rest.dropWhile (· ≠ "=")).drop 1
    let (ok, bad) := counts.getD kind (0, 0)
    match checkLine kind ins outs with
    | some (expected, actual) =>
      if expected = actual then counts := counts.insert kind (ok + 1, bad)
      else
        counts := counts.insert kind (ok, bad + 1)
        failures := failures + 1
        IO.eprintln s!"MISMATCH {kind}\n  rust: {expected}\n  lean: {actual}"
    | none =>
      counts := counts.insert kind (ok, bad + 1)
      failures := failures + 1
      IO.eprintln s!"UNPARSED {kind}: {line.take 100}"
  for (kind, (ok, bad)) in counts.toList.mergeSort (fun a b => a.1 ≤ b.1) do
    IO.println s!"{kind}: {ok} agree, {bad} differ"
  IO.println s!"{lines.length} vectors, {failures} failures"
  return if failures = 0 then 0 else 1
