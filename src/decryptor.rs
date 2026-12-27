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

use crate::encryptor::Encryptor;
use aes_gcm::aead::{Aead, KeyInit, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use rsa::PrivateKey;
use rsa::sha2::Sha384;
use rsa::traits::PublicKeyParts;
use std::error::Error;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub struct Decryptor {
    private_key: PrivateKey,
}

impl Decryptor {
    /// AES-256 key length in bytes.
    const KEY_SIZE: usize = 32;
    /// AES-GCM nonce length in bytes.
    const NONCE_SIZE: usize = 12;
    /// AES-GCM authentication tag length in bytes.
    const TAG_SIZE: usize = 16;

    pub fn new(private_key: PrivateKey) -> Self {
        Self { private_key }
    }

    /// Decrypt a file written by `Encryptor::encrypt`.
    ///
    /// The input is an RSA-encrypted header (the AES key and base nonce) followed
    /// by a sequence of ciphertext chunks. Each chunk encrypts up to
    /// `Encryptor::CHUNK_SIZE` plaintext bytes with its own nonce — the base
    /// nonce with its 4-byte counter field set to the chunk index — and is stored
    /// as `ciphertext || 16-byte GCM tag`. Chunks are decrypted in order and the
    /// recovered plaintext is written to the output file.
    ///
    /// Reads are done in `Encryptor::CHUNK_SIZE + TAG_SIZE` blocks so memory use
    /// stays flat regardless of file size; the final read holds the last (shorter)
    /// chunk. A non-full read therefore always marks the end of the file.
    pub fn decrypt(&self, input: &Path, output: &Path) -> Result<(), Box<dyn Error>> {
        let mut input_file = File::open(input)?;

        // 1. Decrypt the header to recover the AES key and the base nonce.  The header is
        //    512 bytes in size.
        let mut cipher_header = vec![0u8; self.private_key.size()];
        input_file.read_exact(&mut cipher_header)?;

        let header = self.private_key.oaep_decrypt::<Sha384>(&cipher_header)?;

        if header.len() < Self::KEY_SIZE + Self::NONCE_SIZE {
            return Err(std::io::Error::other("encrypted header is too short").into());
        }

        // From 0 to key_size bytes we have the AES key and from key_size bytes to key_size
        // bytes + nonce we have the nonce.
        let key_bytes = &header[..Self::KEY_SIZE];
        let nonce_bytes = &header[Self::KEY_SIZE..Self::KEY_SIZE + Self::NONCE_SIZE];

        let aes_engine = Aes256Gcm::new_from_slice(key_bytes)?;

        let mut base_nonce: Nonce<U12> = Nonce::default();
        base_nonce.as_mut_slice().copy_from_slice(nonce_bytes);

        // 2. Stream the ciphertext chunks, deriving a per-chunk nonce as we go.
        let mut output_file = File::create_new(output)?;
        let mut buffer: [u8; Encryptor::CHUNK_SIZE + Self::TAG_SIZE] =
            [0; Encryptor::CHUNK_SIZE + Self::TAG_SIZE];
        let mut chunk_index: u32 = 0;

        loop {
            let bytes_read = input_file.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }

            // Derive this chunk's nonce: keep the random prefix, set the counter.
            let mut chunk_nonce = base_nonce;
            chunk_nonce.as_mut_slice()[Encryptor::NONCE_COUNTER_OFFSET..]
                .copy_from_slice(&chunk_index.to_be_bytes());

            // buffer[..bytes_read] is `ciphertext || tag` for this chunk.
            let plaintext = aes_engine.decrypt(&chunk_nonce, &buffer[..bytes_read])?;
            output_file.write_all(&plaintext)?;

            chunk_index = chunk_index.checked_add(1).ok_or_else(|| {
                std::io::Error::other("chunk counter overflow; file exceeds supported size")
            })?;
        }

        Ok(())
    }
}
