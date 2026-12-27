// Copyright (c) 2026, PlanetGeek LLC
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of
//    conditions and the following disclaimer in the documentation and/or other materials
//    provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS
// OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
// OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use crate::key_store::KeyStore;
use rsa::PrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};

const DEFAULT_KEY_SIZE: usize = 4096;

pub fn generate_key() -> Result<PrivateKey, Box<dyn std::error::Error>> {
    let mut rng = rand::rng();
    Ok(PrivateKey::new(&mut rng, DEFAULT_KEY_SIZE)?)
}

pub struct KeyManger<T: KeyStore + Clone> {
    store: T,
}

impl<T: KeyStore + Clone> KeyManger<T> {
    pub fn new(store: &T) -> Self {
        Self {
            store: store.clone(),
        }
    }

    pub fn load_key(&self, name: &str) -> Result<PrivateKey, Box<dyn std::error::Error>> {
        let private_key_data = self.store.read_key(name)?;
        Ok(PrivateKey::from_pkcs8_pem(&private_key_data)?)
    }

    pub fn save_key(
        &self,
        pkey: &PrivateKey,
        name: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let zeroing_string = pkey.to_pkcs8_pem(LineEnding::LF)?;
        Ok(self.store.write_key(name, zeroing_string.as_str())?)
    }

    pub fn list_keys(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        self.store.list_keys()
    }
}
