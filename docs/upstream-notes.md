# Notes for the maintainers of the Vultisig SDK

Status: **not sent.** These are observations made while plugging a second MPC engine into the
SDK through its `MpcEngine` interface (`@vultisig/mpc-types`). They are kept here so that the
owner of this project can decide whether and how to pass them on. All of them were made from
the SDK's MIT-licensed sources at commit `7387b2a`; nothing here is about the internals of the
SDK's default engine, which this project never read.

None of these is a report of a vulnerability in the SDK as shipped. They are what a second
engine runs into.

## 1. An entry point that does not import the default engine

The published bundles import the default engine unconditionally. Registering another engine
first (`configureMpc`) makes the SDK use it, but the default engine's modules are still loaded.
A product that wants to ship without them needs an entry point that leaves the import out.
(This project's demo runs the SDK from source with those imports replaced by modules that throw.)

## 2. The "keygen complete" signal

`packages/core/mpc/keygenComplete.ts`: each device posts its name to `/complete/<sessionId>` on
the relay, and waits (about ten seconds) for the names of the others.

- The list is not authenticated: any holder of the session id can post any name.
- `SecureVaultCreationService` fails the vault creation when a name is missing;
  `JoinSecureVaultService` logs a warning and goes on.

For an engine in which a key generation can finish on some devices and fail on others, this is
not enough to decide that a vault exists. A confirmation that is bound to the key (for example a
value derived from the key generation's transcript, compared by the users or signed with keys
the key generation established) would be. This engine offers such a value: `vaultFingerprint`.

## 3. Device identity in pairing

As far as the SDK's pairing data shows, the pairing QR code carries the session id and the relay
encryption key, but no key of the device. A key generation therefore cannot authenticate its first message. If the QR code (or
the join message) carried a public key per device, an engine could authenticate every message
from the first one on, and the fingerprint comparison of note 2 would become a second line of
defence instead of the only one.

## 4. The engine interface and a vault's two keys

`SchnorrEngine.createKeygenSession(setup, localPartyId)` receives the setup of the ECDSA key
generation and nothing else. An engine that wants to tie the EdDSA key to the devices of the
ECDSA key has to remember the ECDSA key share on its own and recognise the setup. This engine
does that, and with `tssBatching` its EdDSA session waits for the ECDSA one. A parameter for
"the key share this key generation belongs to" would make this explicit.

## 5. The initiating device's name in a signing

`RelaySigningService.generateSessionParams` gives the device that starts a signing a new party
name; the other signers join under the names they had at key generation. An engine that checks
messages against the key holders has to work out which holder the new name stands for. This
engine records it in the signing setup and checks it cryptographically. Using the stored
`localPartyId` of the vault would avoid the guess.

## 6. Several hashes in one transaction

The starting side signs the hashes of a transaction in the order it is given; the co-signer
script (`cosigner.ts`) sorts them. For a transaction with several hashes (a Bitcoin transaction
with several inputs) the two sides could pair different hashes and wait for each other. Not
verified beyond reading the code; worth a test.

## 7. No public call to co-sign

The SDK offers a call to start a signing. The other side is expected to be a Vultisig app. A
product built on the SDK alone needs a co-signing entry point; this project's demo adapts the
SDK's own co-signer script.

## 8. Defaults that reach production services

Without configuration, starting a signing sends a push-notification request to
`api.vultisig.com`, and the relay default is the production relay; the secure-vault end-to-end
tests use it too. A test or a demo that forgets to override three addresses talks to production.
A single "offline / local" switch would prevent that.

## 9. Keygen loops swallow engine errors

`dkls.ts` and `schnorrKeygen.ts` catch whatever `inputMessage` throws and keep polling, so an
engine's precise error ("party 2 sent a bad proof") surfaces only as a timeout. This engine
works around it: a failed session reports "complete" and throws from `finish()`. Letting the
error through would give users the real reason.
