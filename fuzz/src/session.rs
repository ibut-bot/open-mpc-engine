//! One interface over the four session types of the core, so the harness code
//! is written once.

use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::eddsa::{EddsaKeygenSession, EddsaSignSession};
use ome_core::mailbox::OutMessage;
use ome_core::Error;

pub trait Session {
    fn out(&mut self) -> Option<OutMessage>;
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error>;
    fn done(&self) -> bool;
    /// `finish()`, with the result as bytes: a signature, or the key share in
    /// its stored form.
    fn result(&mut self) -> Result<Vec<u8>, Error>;
}

impl Session for KeygenSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
    fn done(&self) -> bool {
        self.is_done()
    }
    fn result(&mut self) -> Result<Vec<u8>, Error> {
        self.finish()?.to_bytes()
    }
}

impl Session for SignSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
    fn done(&self) -> bool {
        self.is_done()
    }
    fn result(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.finish()?.to_vec())
    }
}

impl Session for EddsaKeygenSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
    fn done(&self) -> bool {
        self.is_done()
    }
    fn result(&mut self) -> Result<Vec<u8>, Error> {
        self.finish()?.to_bytes()
    }
}

impl Session for EddsaSignSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
    fn done(&self) -> bool {
        self.is_done()
    }
    fn result(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.finish()?.to_vec())
    }
}
