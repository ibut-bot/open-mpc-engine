# Design decisions that were left open, and what was decided

Date: 2026-12-12. The assurance round ended with a list of questions that are not bugs but
choices. The project owner left them to the implementer's judgement. This page records each
choice: the question in plain words, the options, what was chosen, why, what it means for
somebody who uses the engine, and how to change it later. An auditor may well decide differently;
every item is also in [audit-scope.md](audit-scope.md).

| | Question | Decision | Code changed? |
|---|---|---|---|
| C1 | Where does the ban on a cheating co-signer live? | Outside the key share: engine memory, `onBan` to store it, `bans` to restore it | No |
| C2 | EdDSA key generation with the SDK's `tssBatching` option | Bound to the ECDSA key in both orders; the session waits for the device keys | **Yes** |
| C3 | The oblivious-transfer layer is not the construction the paper names | Keep it; first item for the audit | No |
| C4 | Signing with more signers than the threshold | Allowed, as before | No |
| C5 | The parameter ρ of the multiplication: 2 or 1 | Stays 2 | No |
| D1 | Devices cannot identify each other in the first message of a key generation | New: a vault fingerprint that people compare | **Yes** |
| D2 | Rules the application must follow | Written down in one place; the SDK's own "all done" signal was checked | Docs |
| D3 | Notes for the SDK's maintainers | Written, kept in this repository, **not sent** | Docs |

## C1. Where the ban lives

**The question.** When a co-signer fails a check during signing, the engine must never sign with
it again for that key: with a crafted message a cheater can learn about one bit of the honest
device's secret per signing, and only failed attempts are noticed. The engine object remembers
the ban and calls `onBan`; the application has to store it and hand it back (`bans`) at the next
start. Should the ban be written into the key share itself instead, so that it cannot be lost?

**Options.**

1. *Leave it with the application* (today). Small, no format change. The protection depends on
   the application storing the list.
2. *Write it into the key share.* The ban would travel with the key share. But the SDK stores a
   key share once, at vault creation, as fixed bytes inside the vault, and its engine interface
   has no way to hand a changed key share back after a signing. So this needs an SDK change as
   well, and the application still has to save the new bytes. It also does not reach backups
   made before the ban, or a second process that loaded the share earlier.

**Decision: option 1.** Option 2 costs a format change and an SDK change and still leaves the
application responsible for saving something. It moves the problem; it does not remove it.

**What it means.** An application that drops the `onBan` record loses the protection at the next
restart. This is rule 2 in [the engine's README](../packages/engine/README.md). The safe reaction
to a ban is a new vault without that device; there is no key refresh in this version.

**To change later.** Add a "banned parties" field to the key share format (`spec/03`), let
signing sessions return an updated share, and extend the SDK interface to store it.

## C2. `tssBatching`: the EdDSA key generation is now bound in both orders

**The question.** A vault has two keys. Since the last round the EdDSA key generation is *bound*
to the devices of the ECDSA key: only they can take part. That worked when the SDK created the
keys one after the other (its default). With the `tssBatching` option the SDK starts both
together; there was no ECDSA key to bind to yet, so the EdDSA key generation ran unbound and a
stranger on the relay could again speak first in a device's name.

**Options.** (1) Tell applications not to use `tssBatching`. (2) Add a new engine call with which
the application hands the ECDSA key share to the EdDSA key generation: needs an SDK change.
(3) Let the engine handle it: the EdDSA session waits until this device's ECDSA key generation
has finished, then starts bound.

**Decision: option 3, and a simpler rule.** The kind of an EdDSA key generation now follows from
the setup alone. The SDK creates both keys of a vault on the setup of the ECDSA key generation.
On such a setup the EdDSA key generation is always bound; if the device keys are not there yet,
the session sends nothing and keeps what arrives until they are. Only an EdDSA key generation on
a setup of its own runs unbound. There is no fallback from one to the other.

**What it means.** A vault has one moment of "trust on first use" (the first message of the
ECDSA key generation), not two, whichever option the application uses. With `tssBatching` the
EdDSA key generation effectively starts when the ECDSA one ends, so the two no longer overlap
much; the SDK's own loop with `tssBatching` passes unchanged (`sdk-loops.test.ts`). If the ECDSA
key generation fails on a device, its EdDSA session never starts and the SDK's loop times out.
The waiting is done in the TypeScript engine; another binding of the core has to implement the
same rule (`spec/04` §4.1).

## C3. The oblivious-transfer layer

**The question.** The paper builds its multiplication on a particular oblivious-transfer
construction. This project uses a different, published one (base OT after Zhou et al.,
ePrint 2022/1525; extension in the style of KOS15 / SoftSpokenOT), adapted from the open-source
`0xCarbon/DKLs23` and cut down to what the protocol needs. Keep it, or rewrite it to match the
paper exactly?

**Decision: keep it.** A rewrite by the same hands, without a specialist to check it, would
replace one construction no expert has reviewed with another one no expert has reviewed, and
throw away the tests, the fuzzing and two reviews the present code has had. The honest position
is that this layer is the part of the project that most needs a cryptographer, and it is the
first item in [audit-scope.md](audit-scope.md).

**What it means.** The security argument of the paper does not carry over to this layer word for
word. Until an audit says otherwise, treat the ECDSA side as unproven in this respect.

## C4. More signers than the threshold

**The question.** In a 2-of-3 vault, may all three devices sign together? The arithmetic works
and is tested; the paper states its proof for exactly as many signers as the threshold.

**Decision: allowed.** The SDK, not the engine, decides which devices sign: every device that is
online joins. Refusing a larger group would make ordinary signings fail for a reason the user
cannot see. The protocol run by a larger group is the same protocol with more pairs.

**What it means.** An application that wants to stay inside the letter of the proof names exactly
threshold-many signers in the signing setup. The engine does not enforce it.

## C5. ρ = 2

**The question.** The multiplication repeats one of its checks ρ times. The paper's text says 2;
its analysis and its traffic figures fit 1, so the 2 is probably a misprint.

**Decision: stays 2.** The larger value is the safe one. It costs about a quarter of the largest
signing message, which nobody notices next to the relay. Changing it to 1 on the strength of
"probably a misprint" is not a call for an implementer to make.

**To change later.** One constant (`spec/02`, appendix A) once an auditor or the authors confirm.

## D1. Device identity when a vault is created: the fingerprint

**The problem.** When a vault is created, the devices do not know each other's keys. The first
message of the key generation therefore cannot be checked. Somebody who controls the relay, or
who holds the relay key of the session, can use that moment to take the seat of a device, or to
keep the devices apart and create one vault with each. No device can notice by itself.

**The complete fix is outside this repository.** Devices would need identity keys that are
exchanged out of band, for example inside the pairing QR code, so that the first message can be
signed. That is a change to the SDK and the apps.

**What was done here.** Every key share now has a *fingerprint*: a hash of the public data of the
key and of the channel key of every device, shown as eight groups of five digits
(`engine.vaultFingerprint(ecdsa, eddsa)`, `keyshare.fingerprintCode()`, `spec/03`). Each device
finds its own key in its own seat, so if all the devices that were meant to take part show the
same code, every seat belongs to one of them. Devices that an intruder kept apart show different
codes; a test plays exactly that attack. The people compare the codes on the screens, not
through the relay.

**What it means.** The gap is closed only if the application shows the code and the people look.
It is the same idea as the safety numbers of messaging apps. It does not protect against a
device that is one of the intended ones and cheats.

## D2. What the application must do

Collected in [the engine's README](../packages/engine/README.md), "What the application must do":
compare the fingerprint before a vault is used; store and restore bans; treat a failed key
generation as final; load a key share before signing with it.

One open question from the assurance round was checked against the SDK's MIT sources
(`packages/core/mpc/keygenComplete.ts`, `SecureVaultCreationService.ts`,
`JoinSecureVaultService.ts`, at commit `7387b2a`): *does the SDK wait for every device before it
treats a vault as created?*

- Each device posts its name to a "complete" list on the relay when its key generations are done.
- The device that started the vault creation waits up to about ten seconds for the names of all
  other devices and fails the vault creation if one is missing.
- A device that *joined* waits as long, but on a missing name it only logs a warning and creates
  the vault anyway.
- The list is not authenticated: anybody who knows the session id can post a name, and the relay
  can answer whatever it likes.

So the signal is a convenience, not evidence. With this engine a key generation can end with a
key share on some devices and an error on others, and the signal will not reliably tell. The
fingerprint comparison (D1) is the check that does not depend on the relay.

## D3. Notes for the SDK's maintainers

The observations about the SDK that came up during this work are collected in
[upstream-notes.md](upstream-notes.md). They have **not** been sent to the Vultisig project:
reporting to another project is the owner's step to take, not the implementer's.
