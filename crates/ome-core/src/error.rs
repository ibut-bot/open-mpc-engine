//! Error type and the numeric codes of spec `00-conventions.md` §7.

/// Everything that can go wrong in the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Setup message does not parse or is not acceptable (code 1).
    BadSetup(&'static str),
    /// Keyshare bytes rejected (code 2).
    BadKeyshare(&'static str),
    /// Setup and keyshare do not belong together (code 3).
    KeyMismatch(&'static str),
    /// Conflicting round-1 messages or a degenerate nonce; retryable (code 4).
    Conflict(&'static str),
    /// Parties hold inconsistent views (echo/confirmation/pk-sum mismatch) (code 5).
    Inconsistent(&'static str),
    /// The assembled signature does not verify (code 6).
    InvalidSignature,
    /// Operation not supported by this engine version (code 7).
    Unsupported(&'static str),
    /// API misuse, e.g. `finish` before the session is done (code 8).
    State(&'static str),
    /// An authenticated message from the party at wire index `index` failed a
    /// check this party can verify (code 100 + index).
    PartyMisbehaved { index: u8, reason: &'static str },
    /// Bytes that are not a well-formed message for this session. The delivery
    /// layer drops such input silently; it never aborts a session.
    Malformed(&'static str),
}

impl Error {
    /// Numeric code surfaced to the SDK. `Malformed` is internal and maps to 0.
    pub fn code(&self) -> u32 {
        match self {
            Error::BadSetup(_) => 1,
            Error::BadKeyshare(_) => 2,
            Error::KeyMismatch(_) => 3,
            Error::Conflict(_) => 4,
            Error::Inconsistent(_) => 5,
            Error::InvalidSignature => 6,
            Error::Unsupported(_) => 7,
            Error::State(_) => 8,
            Error::PartyMisbehaved { index, .. } => 100 + (*index as u32),
            Error::Malformed(_) => 0,
        }
    }

    /// Shorthand used by the protocol checks ("→ blame j" in the spec).
    pub fn blame(index: u8, reason: &'static str) -> Error {
        Error::PartyMisbehaved { index, reason }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::BadSetup(m) => write!(f, "bad setup message: {m}"),
            Error::BadKeyshare(m) => write!(f, "bad keyshare: {m}"),
            Error::KeyMismatch(m) => write!(f, "setup does not match keyshare: {m}"),
            Error::Conflict(m) => write!(f, "conflict (retry): {m}"),
            Error::Inconsistent(m) => write!(f, "inconsistent views between parties: {m}"),
            Error::InvalidSignature => write!(f, "assembled signature does not verify"),
            Error::Unsupported(m) => write!(f, "not supported by open-mpc-engine: {m}"),
            Error::State(m) => write!(f, "invalid session state: {m}"),
            Error::PartyMisbehaved { index, reason } => {
                write!(f, "party at index {index} misbehaved: {reason}")
            }
            Error::Malformed(m) => write!(f, "malformed message: {m}"),
        }
    }
}

impl std::error::Error for Error {}
