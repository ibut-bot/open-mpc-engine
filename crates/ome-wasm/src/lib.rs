//! WebAssembly bindings for `ome-core`.
//!
//! This crate is the "imperative shell" for JavaScript: it draws a fresh seed
//! from the platform's secure random source for every session object, turns
//! core errors into JavaScript `Error`s that carry a numeric `code` (spec
//! `00-conventions.md` §7), and otherwise only forwards calls. No protocol
//! logic lives here.

use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::eddsa::{EddsaKeygenSession as CoreEddsaKeygenSession, EddsaKeyshare as CoreEddsaKeyshare, EddsaSignSession as CoreEddsaSignSession};
use ome_core::envelope::Envelope;
use ome_core::error::Error;
use ome_core::keyshare::{
    fingerprint_code as core_fingerprint_code, vault_fingerprint as core_vault_fingerprint, DeviceKeys as CoreDeviceKeys, EcdsaKeyshare as CoreEcdsaKeyshare,
};
use ome_core::mailbox::OutMessage;
use ome_core::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN, KIND_EDDSA_KEYGEN, KIND_EDDSA_SIGN};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

// ------------------------------------------------------------ allocator

/// Heap allocator that overwrites every block with zeros before it is freed.
///
/// Some secrets pass through heap blocks that neither this crate nor `ome-core`
/// can wipe, because a dependency owns them (for example `frost-core` builds
/// `random ‖ signing share` in a `Vec` for every nonce and frees it as is).
/// Wiping in the allocator covers those, and every block we forget ourselves.
/// It does not cover the stack.
#[cfg(target_arch = "wasm32")]
mod wipe_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use zeroize::Zeroize;

    pub struct WipeOnFree;

    unsafe fn wipe(ptr: *mut u8, len: usize) {
        // SAFETY: the caller passes a live block of exactly `len` bytes.
        unsafe { core::slice::from_raw_parts_mut(ptr, len) }.zeroize();
    }

    // SAFETY: every call is forwarded to the system allocator with the layout it
    // was given; the only addition is writing zeros into a block we still own.
    unsafe impl GlobalAlloc for WipeOnFree {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe {
                wipe(ptr, layout.size());
                System.dealloc(ptr, layout)
            }
        }
        // Never let the system allocator move a block itself: it would leave the
        // old bytes behind. Allocate, copy, wipe the old block, free it.
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            unsafe {
                let new = System.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
                if !new.is_null() {
                    core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                    wipe(ptr, layout.size());
                    System.dealloc(ptr, layout);
                }
                new
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOC: wipe_alloc::WipeOnFree = wipe_alloc::WipeOnFree;

// ------------------------------------------------------------ stack scrub

/// How much stack below the caller is overwritten. Larger than the deepest
/// call chain of a protocol step (the largest single frame is about 4 KiB).
const SCRUB_BYTES: usize = 64 * 1024;

/// Overwrites with zeros the stack region that the call which has just
/// returned used. The compiler leaves by-value copies of secrets in dead stack
/// frames (function arguments, moved values) that no `zeroize` in the source
/// can reach; this removes them once the step is over.
#[inline(never)]
fn scrub_stack() {
    let mut used = [0u8; SCRUB_BYTES];
    used.zeroize();
}

/// Never inlined, so that everything `step` puts on the stack (the compiler
/// may inline whole core functions into it) lies below the caller's frame,
/// which is where `scrub_stack` writes afterwards.
#[inline(never)]
fn run<T>(step: impl FnOnce() -> T) -> T {
    step()
}

/// Runs one step that handles secrets, then overwrites the stack it used.
/// What the step returns passes through the caller's own frame, which is not
/// overwritten: a step returns a secret only inside a `Box` (a pointer) or in
/// a buffer the caller wipes.
fn scrubbed<T>(step: impl FnOnce() -> T) -> T {
    let out = run(step);
    scrub_stack();
    out
}

// ----------------------------------------------------------------- errors

fn js_error(code: u32, message: &str, party: Option<&str>) -> JsValue {
    let e = js_sys::Error::new(message);
    e.set_name("OmeError");
    let _ = js_sys::Reflect::set(&e, &JsValue::from_str("code"), &JsValue::from_f64(code as f64));
    if let Some(p) = party {
        let _ = js_sys::Reflect::set(&e, &JsValue::from_str("partyId"), &JsValue::from_str(p));
    }
    e.into()
}

/// Core error → JavaScript error. `party_ids` are the session's parties in wire
/// order, so a "party misbehaved" error can name the party.
fn to_js(e: &Error, party_ids: &[String]) -> JsValue {
    match e {
        Error::PartyMisbehaved { index, reason } => {
            let who = party_ids.get(*index as usize).map(|s| s.as_str());
            let msg = match who {
                Some(id) => format!("party \"{id}\" (index {index}) misbehaved: {reason}"),
                None => format!("party at index {index} misbehaved: {reason}"),
            };
            js_error(e.code(), &msg, who)
        }
        other => js_error(other.code(), &other.to_string(), None),
    }
}

fn plain(e: &Error) -> JsValue {
    to_js(e, &[])
}

/// 32 bytes from the platform CSPRNG; one call per session object.
fn fresh_seed() -> Result<[u8; 32], JsValue> {
    let mut seed = [0u8; 32];
    match getrandom::getrandom(&mut seed) {
        Ok(()) => Ok(seed),
        Err(_) => Err(js_error(8, "invalid session state: no secure random source is available", None)),
    }
}

fn array32(bytes: &[u8], what: &'static str) -> Result<[u8; 32], JsValue> {
    if bytes.len() != 32 {
        return Err(plain(&Error::BadSetup(what)));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

// --------------------------------------------------------------- messages

/// One outbound message: the same bytes go to every receiver.
#[wasm_bindgen]
pub struct Message {
    body: Vec<u8>,
    receivers: Vec<String>,
}

#[wasm_bindgen]
impl Message {
    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn receivers(&self) -> Vec<String> {
        self.receivers.clone()
    }
}

fn message(m: OutMessage) -> Message {
    Message { body: m.body, receivers: m.receivers }
}

// ----------------------------------------------------------------- setups

/// Engine version, for diagnostics.
#[wasm_bindgen(js_name = engineVersion)]
pub fn engine_version() -> String {
    format!("open-mpc-engine {} (ome-core: DKLs23 ECDSA, FROST Ed25519)", env!("CARGO_PKG_VERSION"))
}

fn keygen_setup(kind: u8, key_id: Option<Vec<u8>>, threshold: u32, party_ids: Vec<String>) -> Result<Vec<u8>, JsValue> {
    if threshold > 255 {
        return Err(plain(&Error::BadSetup("threshold out of range")));
    }
    let key_id = match key_id {
        Some(k) => Some(array32(&k, "key id must be 32 bytes")?),
        None => None,
    };
    let setup = KeygenSetup { kind, instance_id: fresh_seed()?, threshold: threshold as u8, key_id, party_ids };
    setup.encode().map_err(|e| plain(&e))
}

fn sign_setup(
    kind: u8,
    key_id: &[u8],
    chain_path: &str,
    message: &[u8],
    party_ids: Vec<String>,
    holders: Option<Vec<String>>,
) -> Result<Vec<u8>, JsValue> {
    let setup = SignSetup {
        kind,
        instance_id: fresh_seed()?,
        key_id: array32(key_id, "key id must be 32 bytes")?,
        message: message.to_vec(),
        path: chain_path.to_string(),
        party_ids,
        holders: holders.unwrap_or_default(),
    };
    setup.encode().map_err(|e| plain(&e))
}

/// EdDSA keygen setup. `key_id`: 32 bytes, or absent to derive it from the public key.
#[wasm_bindgen(js_name = eddsaKeygenSetup)]
pub fn eddsa_keygen_setup(key_id: Option<Vec<u8>>, threshold: u32, party_ids: Vec<String>) -> Result<Vec<u8>, JsValue> {
    keygen_setup(KIND_EDDSA_KEYGEN, key_id, threshold, party_ids)
}

/// EdDSA sign setup. `message` is what Ed25519 signs (1 to 4096 bytes). The
/// chain path is recorded and ignored: EdDSA signs with the root key.
/// `holders`: see [`ecdsa_sign_setup`].
#[wasm_bindgen(js_name = eddsaSignSetup)]
pub fn eddsa_sign_setup(
    key_id: &[u8],
    chain_path: &str,
    message: &[u8],
    party_ids: Vec<String>,
    holders: Option<Vec<String>>,
) -> Result<Vec<u8>, JsValue> {
    sign_setup(KIND_EDDSA_SIGN, key_id, chain_path, message, party_ids, holders)
}

/// The protocol a protocol message belongs to (1 ECDSA keygen, 2 ECDSA
/// signing, 3 EdDSA keygen, 4 EdDSA signing), or `undefined` if the bytes are
/// not one of our messages. Nothing is authenticated here.
#[wasm_bindgen(js_name = messageKind)]
pub fn message_kind(bytes: &[u8]) -> Option<u8> {
    match Envelope::decode(bytes) {
        Ok(e) => Some(e.kind),
        Err(_) => None,
    }
}

/// Is `bytes` an EdDSA keygen message of the ceremony that uses `setup`?
/// Judged by the envelope header alone (kind and setup id); nothing is
/// authenticated here. Used by the TypeScript engine to decide which early
/// messages to keep for the EdDSA keygen session.
#[wasm_bindgen(js_name = isEddsaKeygenMessageFor)]
pub fn is_eddsa_keygen_message_for(setup: &[u8], bytes: &[u8]) -> bool {
    match Envelope::decode(bytes) {
        Ok(e) => e.kind == KIND_EDDSA_KEYGEN && e.psid == ome_core::eddsa::keygen::keygen_psid(setup),
        Err(_) => false,
    }
}

/// ECDSA keygen setup. `key_id`: 32 bytes, or absent to derive it from the public key.
#[wasm_bindgen(js_name = ecdsaKeygenSetup)]
pub fn ecdsa_keygen_setup(key_id: Option<Vec<u8>>, threshold: u32, party_ids: Vec<String>) -> Result<Vec<u8>, JsValue> {
    keygen_setup(KIND_ECDSA_KEYGEN, key_id, threshold, party_ids)
}

/// ECDSA sign setup. `message_hash` is the 32-byte digest to sign.
///
/// `party_ids` are the signers' names in this session. `holders`, if given,
/// has one entry per signer: the name that signer had at key generation, or an
/// empty string if it is the same.
#[wasm_bindgen(js_name = ecdsaSignSetup)]
pub fn ecdsa_sign_setup(
    key_id: &[u8],
    chain_path: &str,
    message_hash: &[u8],
    party_ids: Vec<String>,
    holders: Option<Vec<String>>,
) -> Result<Vec<u8>, JsValue> {
    sign_setup(KIND_ECDSA_SIGN, key_id, chain_path, message_hash, party_ids, holders)
}

/// The message (hash) a sign setup asks to sign, or `undefined` if the bytes are
/// not one of our sign setups.
#[wasm_bindgen(js_name = signSetupMessageHash)]
pub fn sign_setup_message_hash(setup: &[u8]) -> Option<Vec<u8>> {
    match SignSetup::decode(setup) {
        Ok(s) => Some(s.message),
        Err(_) => None,
    }
}

/// The key id a sign setup refers to, or `undefined`.
#[wasm_bindgen(js_name = signSetupKeyId)]
pub fn sign_setup_key_id(setup: &[u8]) -> Option<Vec<u8>> {
    match SignSetup::decode(setup) {
        Ok(s) => Some(s.key_id.to_vec()),
        Err(_) => None,
    }
}

/// The kind of a setup message: 1 ECDSA keygen, 2 ECDSA signing, 3 EdDSA
/// keygen, 4 EdDSA signing (the numbers of `messageKind`), or `undefined` if
/// the bytes are not a valid setup message.
#[wasm_bindgen(js_name = setupKind)]
pub fn setup_kind(setup: &[u8]) -> Option<u8> {
    if let Ok(s) = SignSetup::decode(setup) {
        return Some(s.kind);
    }
    match KeygenSetup::decode(setup) {
        Ok(s) => Some(s.kind),
        Err(_) => None,
    }
}

/// The party ids of a keygen or sign setup in wire order, or `undefined`.
#[wasm_bindgen(js_name = setupPartyIds)]
pub fn setup_party_ids(setup: &[u8]) -> Option<Vec<String>> {
    if let Ok(s) = SignSetup::decode(setup) {
        return Some(s.party_ids);
    }
    match KeygenSetup::decode(setup) {
        Ok(s) => Some(s.party_ids),
        Err(_) => None,
    }
}

/// For every signer of a sign setup, in wire order, the name it had at key
/// generation (which is its session name unless the setup says otherwise), or
/// `undefined` if the bytes are not a sign setup.
#[wasm_bindgen(js_name = setupHolderIds)]
pub fn setup_holder_ids(setup: &[u8]) -> Option<Vec<String>> {
    match SignSetup::decode(setup) {
        Ok(s) => Some(s.holder_ids()),
        Err(_) => None,
    }
}

/// A fingerprint (32 bytes) as a code for people to compare: eight groups of
/// five digits. `undefined` if the input is not 32 bytes long.
#[wasm_bindgen(js_name = fingerprintCode)]
pub fn fingerprint_code(fingerprint: &[u8]) -> Option<String> {
    let fp: [u8; 32] = fingerprint.try_into().ok()?;
    Some(core_fingerprint_code(&fp))
}

/// The fingerprint of a vault with an ECDSA and an EdDSA key, 32 bytes.
#[wasm_bindgen(js_name = vaultFingerprint)]
pub fn vault_fingerprint(ecdsa: &EcdsaKeyshare, eddsa: &EddsaKeyshare) -> Vec<u8> {
    core_vault_fingerprint(&ecdsa.inner.fingerprint(), &eddsa.inner.fingerprint()).to_vec()
}

// --------------------------------------------------------------- keyshare

/// The device keys of a vault, taken from this device's ECDSA key share: its
/// own channel secret key and the channel public keys of all devices, as the
/// ECDSA key generation confirmed them. Given to `EddsaKeygenSession.boundTo`,
/// they make the EdDSA key generation of the same vault complete only with
/// those devices (spec `04-eddsa-frost.md` §2.5). SECRET: stays inside
/// WebAssembly memory and is wiped when the object is freed.
#[wasm_bindgen]
pub struct DeviceKeys {
    inner: Box<CoreDeviceKeys>,
}

#[wasm_bindgen]
impl DeviceKeys {
    /// Id of the ECDSA key these device keys come from.
    #[wasm_bindgen(js_name = keyId)]
    pub fn key_id(&self) -> Vec<u8> {
        self.inner.key_id.to_vec()
    }
}

/// An ECDSA (secp256k1) key share.
#[wasm_bindgen]
pub struct EcdsaKeyshare {
    inner: Box<CoreEcdsaKeyshare>,
}

#[wasm_bindgen]
impl EcdsaKeyshare {
    /// Parse and validate stored key share bytes. Rejects anything that is not
    /// an open-mpc-engine secp256k1 key share (code 2).
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<EcdsaKeyshare, JsValue> {
        // Copied by hand (not by the generated glue) so the copy inside
        // WebAssembly memory can be wiped once it has been parsed.
        let mut copy = bytes.to_vec();
        let parsed = scrubbed(|| CoreEcdsaKeyshare::from_bytes(&copy).map(Box::new));
        copy.zeroize();
        match parsed {
            Ok(inner) => Ok(EcdsaKeyshare { inner }),
            Err(e) => Err(plain(&e)),
        }
    }

    /// The key share as bytes, for the caller to store. SECRET. The copy
    /// inside WebAssembly memory is wiped before this returns; the returned
    /// array belongs to JavaScript.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<js_sys::Uint8Array, JsValue> {
        let mut bytes = scrubbed(|| self.inner.to_bytes()).map_err(|e| plain(&e))?;
        let out = js_sys::Uint8Array::from(bytes.as_slice());
        bytes.zeroize();
        Ok(out)
    }

    /// The device keys of this vault, for binding the EdDSA key generation of
    /// the same vault to the same devices. A copy; free it when done.
    #[wasm_bindgen(js_name = deviceKeys)]
    pub fn device_keys(&self) -> DeviceKeys {
        DeviceKeys { inner: scrubbed(|| Box::new(self.inner.device_keys())) }
    }

    /// Compressed public key, 33 bytes.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key_bytes().to_vec()
    }

    /// The fingerprint of this key, 32 bytes: the same on every device that
    /// holds a share of this key among the same devices. Not secret.
    pub fn fingerprint(&self) -> Vec<u8> {
        self.inner.fingerprint().to_vec()
    }

    #[wasm_bindgen(js_name = keyId)]
    pub fn key_id(&self) -> Vec<u8> {
        self.inner.key_id.to_vec()
    }

    #[wasm_bindgen(js_name = rootChainCode)]
    pub fn root_chain_code(&self) -> Vec<u8> {
        self.inner.chain_code.to_vec()
    }

    /// Party ids of the key's holders, in keygen order.
    #[wasm_bindgen(js_name = partyIds)]
    pub fn party_ids(&self) -> Vec<String> {
        self.inner.party_ids.clone()
    }

    /// The holder of this share: its name at key generation.
    #[wasm_bindgen(js_name = localPartyId)]
    pub fn local_party_id(&self) -> String {
        self.inner.party_ids[self.inner.my_index as usize].clone()
    }

    #[wasm_bindgen(getter)]
    pub fn threshold(&self) -> u32 {
        self.inner.threshold as u32
    }
}

// --------------------------------------------------------------- sessions

/// ECDSA distributed key generation, one party's side.
#[wasm_bindgen]
pub struct EcdsaKeygenSession {
    inner: Box<KeygenSession>,
    party_ids: Vec<String>,
}

#[wasm_bindgen]
impl EcdsaKeygenSession {
    #[wasm_bindgen(constructor)]
    pub fn new(setup: &[u8], local_party_id: &str) -> Result<EcdsaKeygenSession, JsValue> {
        let party_ids = match KeygenSetup::decode(setup) {
            Ok(s) => s.party_ids,
            Err(e) => return Err(plain(&e)),
        };
        let made = scrubbed(|| -> Result<_, JsValue> {
            let mut seed = fresh_seed()?;
            let made = KeygenSession::new(setup, local_party_id, &seed).map(Box::new);
            seed.zeroize();
            Ok(made)
        })?;
        match made {
            Ok(inner) => Ok(EcdsaKeygenSession { inner, party_ids }),
            Err(e) => Err(to_js(&e, &party_ids)),
        }
    }

    #[wasm_bindgen(js_name = outputMessage)]
    pub fn output_message(&mut self) -> Option<Message> {
        self.inner.output_message().map(message)
    }

    /// Returns `true` once the key share can be taken with `finish`.
    #[wasm_bindgen(js_name = inputMessage)]
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, JsValue> {
        scrubbed(|| self.inner.input_message(bytes)).map_err(|e| to_js(&e, &self.party_ids))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    pub fn finish(&mut self) -> Result<EcdsaKeyshare, JsValue> {
        match scrubbed(|| self.inner.finish().map(Box::new)) {
            Ok(inner) => Ok(EcdsaKeyshare { inner }),
            Err(e) => Err(to_js(&e, &self.party_ids)),
        }
    }
}

/// ECDSA threshold signing, one party's side.
#[wasm_bindgen]
pub struct EcdsaSignSession {
    inner: Box<SignSession>,
    party_ids: Vec<String>,
}

#[wasm_bindgen]
impl EcdsaSignSession {
    #[wasm_bindgen(constructor)]
    pub fn new(setup: &[u8], local_party_id: &str, keyshare: &EcdsaKeyshare) -> Result<EcdsaSignSession, JsValue> {
        let party_ids = match SignSetup::decode(setup) {
            Ok(s) => s.party_ids,
            Err(e) => return Err(plain(&e)),
        };
        let made = scrubbed(|| -> Result<_, JsValue> {
            let mut seed = fresh_seed()?;
            let made = SignSession::new(setup, local_party_id, &keyshare.inner, &seed).map(Box::new);
            seed.zeroize();
            Ok(made)
        })?;
        match made {
            Ok(inner) => Ok(EcdsaSignSession { inner, party_ids }),
            Err(e) => Err(to_js(&e, &party_ids)),
        }
    }

    #[wasm_bindgen(js_name = outputMessage)]
    pub fn output_message(&mut self) -> Option<Message> {
        self.inner.output_message().map(message)
    }

    /// Returns `true` once the signature can be taken with `finish`.
    #[wasm_bindgen(js_name = inputMessage)]
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, JsValue> {
        scrubbed(|| self.inner.input_message(bytes)).map_err(|e| to_js(&e, &self.party_ids))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    /// `r ‖ s ‖ recovery id`, 65 bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsValue> {
        match scrubbed(|| self.inner.finish()) {
            Ok(sig) => Ok(sig.to_vec()),
            Err(e) => Err(to_js(&e, &self.party_ids)),
        }
    }
}

// ------------------------------------------------------------------ EdDSA

/// An EdDSA (Ed25519) key share.
#[wasm_bindgen]
pub struct EddsaKeyshare {
    inner: Box<CoreEddsaKeyshare>,
}

#[wasm_bindgen]
impl EddsaKeyshare {
    /// Parse and validate stored key share bytes. Rejects anything that is not
    /// an open-mpc-engine Ed25519 key share (code 2).
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<EddsaKeyshare, JsValue> {
        // Copied by hand (not by the generated glue) so the copy inside
        // WebAssembly memory can be wiped once it has been parsed.
        let mut copy = bytes.to_vec();
        let parsed = scrubbed(|| CoreEddsaKeyshare::from_bytes(&copy).map(Box::new));
        copy.zeroize();
        match parsed {
            Ok(inner) => Ok(EddsaKeyshare { inner }),
            Err(e) => Err(plain(&e)),
        }
    }

    /// The key share as bytes, for the caller to store. SECRET. The copy
    /// inside WebAssembly memory is wiped before this returns; the returned
    /// array belongs to JavaScript.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<js_sys::Uint8Array, JsValue> {
        let mut bytes = scrubbed(|| self.inner.to_bytes()).map_err(|e| plain(&e))?;
        let out = js_sys::Uint8Array::from(bytes.as_slice());
        bytes.zeroize();
        Ok(out)
    }

    /// The Ed25519 public key, 32 bytes.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key.to_vec()
    }

    #[wasm_bindgen(js_name = keyId)]
    pub fn key_id(&self) -> Vec<u8> {
        self.inner.key_id.to_vec()
    }

    /// EdDSA keys have no chain code: 32 zero bytes.
    /// The fingerprint of this key, 32 bytes: the same on every device that
    /// holds a share of this key among the same devices. Not secret.
    pub fn fingerprint(&self) -> Vec<u8> {
        self.inner.fingerprint().to_vec()
    }

    #[wasm_bindgen(js_name = rootChainCode)]
    pub fn root_chain_code(&self) -> Vec<u8> {
        vec![0u8; 32]
    }

    /// Party ids of the key's holders, in keygen order.
    #[wasm_bindgen(js_name = partyIds)]
    pub fn party_ids(&self) -> Vec<String> {
        self.inner.party_ids.clone()
    }

    /// The holder of this share: its name at key generation.
    #[wasm_bindgen(js_name = localPartyId)]
    pub fn local_party_id(&self) -> String {
        self.inner.party_ids[self.inner.my_index as usize].clone()
    }

    #[wasm_bindgen(getter)]
    pub fn threshold(&self) -> u32 {
        self.inner.threshold as u32
    }
}

/// EdDSA distributed key generation, one party's side. Accepts the setup of
/// either keygen kind: the SDK reuses the ECDSA keygen setup.
#[wasm_bindgen]
pub struct EddsaKeygenSession {
    inner: Box<CoreEddsaKeygenSession>,
    party_ids: Vec<String>,
}

#[wasm_bindgen]
impl EddsaKeygenSession {
    #[wasm_bindgen(constructor)]
    pub fn new(setup: &[u8], local_party_id: &str) -> Result<EddsaKeygenSession, JsValue> {
        let party_ids = match KeygenSetup::decode(setup) {
            Ok(s) => s.party_ids,
            Err(e) => return Err(plain(&e)),
        };
        let made = scrubbed(|| -> Result<_, JsValue> {
            let mut seed = fresh_seed()?;
            let made = CoreEddsaKeygenSession::new(setup, local_party_id, &seed).map(Box::new);
            seed.zeroize();
            Ok(made)
        })?;
        match made {
            Ok(inner) => Ok(EddsaKeygenSession { inner, party_ids }),
            Err(e) => Err(to_js(&e, &party_ids)),
        }
    }

    /// A key generation bound to the devices of the vault's ECDSA key: every
    /// round, the first one included, is authenticated with the channel keys
    /// that the ECDSA key generation confirmed. All devices of one key
    /// generation must use the same kind of session.
    #[wasm_bindgen(js_name = boundTo)]
    pub fn bound_to(setup: &[u8], local_party_id: &str, devices: &DeviceKeys) -> Result<EddsaKeygenSession, JsValue> {
        let party_ids = match KeygenSetup::decode(setup) {
            Ok(s) => s.party_ids,
            Err(e) => return Err(plain(&e)),
        };
        let made = scrubbed(|| -> Result<_, JsValue> {
            let mut seed = fresh_seed()?;
            let made = CoreEddsaKeygenSession::new_bound(setup, local_party_id, &seed, &devices.inner).map(Box::new);
            seed.zeroize();
            Ok(made)
        })?;
        match made {
            Ok(inner) => Ok(EddsaKeygenSession { inner, party_ids }),
            Err(e) => Err(to_js(&e, &party_ids)),
        }
    }

    /// Is this key generation bound to the devices of an ECDSA key?
    #[wasm_bindgen(js_name = isBound)]
    pub fn is_bound(&self) -> bool {
        self.inner.is_bound()
    }

    #[wasm_bindgen(js_name = outputMessage)]
    pub fn output_message(&mut self) -> Option<Message> {
        self.inner.output_message().map(message)
    }

    /// Returns `true` once the key share can be taken with `finish`.
    #[wasm_bindgen(js_name = inputMessage)]
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, JsValue> {
        scrubbed(|| self.inner.input_message(bytes)).map_err(|e| to_js(&e, &self.party_ids))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    pub fn finish(&mut self) -> Result<EddsaKeyshare, JsValue> {
        match scrubbed(|| self.inner.finish().map(Box::new)) {
            Ok(inner) => Ok(EddsaKeyshare { inner }),
            Err(e) => Err(to_js(&e, &self.party_ids)),
        }
    }
}

/// EdDSA threshold signing (FROST), one party's side.
#[wasm_bindgen]
pub struct EddsaSignSession {
    inner: Box<CoreEddsaSignSession>,
    party_ids: Vec<String>,
}

#[wasm_bindgen]
impl EddsaSignSession {
    #[wasm_bindgen(constructor)]
    pub fn new(setup: &[u8], local_party_id: &str, keyshare: &EddsaKeyshare) -> Result<EddsaSignSession, JsValue> {
        let party_ids = match SignSetup::decode(setup) {
            Ok(s) => s.party_ids,
            Err(e) => return Err(plain(&e)),
        };
        let made = scrubbed(|| -> Result<_, JsValue> {
            let mut seed = fresh_seed()?;
            let made = CoreEddsaSignSession::new(setup, local_party_id, &keyshare.inner, &seed).map(Box::new);
            seed.zeroize();
            Ok(made)
        })?;
        match made {
            Ok(inner) => Ok(EddsaSignSession { inner, party_ids }),
            Err(e) => Err(to_js(&e, &party_ids)),
        }
    }

    #[wasm_bindgen(js_name = outputMessage)]
    pub fn output_message(&mut self) -> Option<Message> {
        self.inner.output_message().map(message)
    }

    /// Returns `true` once the signature can be taken with `finish`.
    #[wasm_bindgen(js_name = inputMessage)]
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, JsValue> {
        scrubbed(|| self.inner.input_message(bytes)).map_err(|e| to_js(&e, &self.party_ids))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    /// The Ed25519 signature `R ‖ S`, 64 bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsValue> {
        match scrubbed(|| self.inner.finish()) {
            Ok(sig) => Ok(sig.to_vec()),
            Err(e) => Err(to_js(&e, &self.party_ids)),
        }
    }
}
