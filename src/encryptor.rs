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

use aes_gcm::aead::{Aead, Generate, Key, KeyInit, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use log::info;
use rsa::PublicKey;
use rsa::sha2::Sha384;
use std::error::Error;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub struct Encryptor {
    public_key: PublicKey,
}

impl Encryptor {
    /// Size of each plaintext chunk encrypted with its own nonce.
    pub(crate) const CHUNK_SIZE: usize = 16384;

    /// Byte offset within the 12-byte nonce that holds the per-chunk counter.
    /// The first 8 bytes are random; the last 4 are the counter.
    pub(crate) const NONCE_COUNTER_OFFSET: usize = 8;

    pub fn new(public_key: PublicKey) -> Self {
        Self { public_key }
    }

    /// Encrypt a source file to another file, streaming in fixed-size chunks.
    ///
    /// - Generate an AES 256 key and a 12-byte nonce.
    /// - Reserve the final 4 bytes of the nonce as a per-chunk counter so that
    ///   every chunk is encrypted with a unique nonce, as AES-GCM requires.
    /// - Build a header from the key and base nonce, and encrypt it with the
    ///   public key.
    /// - Stream the input file in `CHUNK_SIZE` chunks, deriving a fresh nonce
    ///   per chunk, and write each chunk's ciphertext (plus its auth tag) to
    ///   the output file.
    ///
    /// A 4-byte counter supports up to 2^32 chunks (~16 TiB at 4 KiB per
    /// chunk) before it would wrap; the counter is guarded so a larger input
    /// fails instead of reusing a nonce.
    pub fn encrypt(&self, input: &Path, output: &Path) -> Result<(), Box<dyn Error>> {
        let data_key = Key::<Aes256Gcm>::generate();
        let mut base_nonce: Nonce<U12> = Nonce::<U12>::generate();
        // Start the per-chunk counter at zero.
        base_nonce.as_mut_slice()[Self::NONCE_COUNTER_OFFSET..]
            .copy_from_slice(&0u32.to_be_bytes());

        let mut header_data: Vec<u8> = Vec::new();
        header_data.extend_from_slice(data_key.as_slice());
        header_data.extend_from_slice(base_nonce.as_slice());

        let cipher_header = self.public_key.oaep_encrypt::<Sha384>(&header_data)?;

        info!(
            "Header data size {} cipher header size {}",
            header_data.len(),
            cipher_header.len()
        );

        // Encrypted data size (32 bytes for the AES key and 12 bytes for the nonce) is
        // 44 bytes.  But encrypted into the header it is 512 bytes long.  When we read it
        // back, we read the entire 512 byte block and extract both the nonce and the
        // AES key.
        let mut output_file = File::create_new(output)?;
        output_file.write_all(cipher_header.as_slice())?;

        let aes_engine = Aes256Gcm::new(&data_key);

        let mut source_file = File::open(input)?;
        let mut buffer: [u8; Self::CHUNK_SIZE] = [0; Self::CHUNK_SIZE];
        let mut chunk_index: u32 = 0;

        loop {
            let bytes_read = source_file.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }

            // Derive this chunk's nonce: keep the random prefix, bump the counter.
            let mut chunk_nonce: Nonce<U12> = base_nonce;
            chunk_nonce.as_mut_slice()[Self::NONCE_COUNTER_OFFSET..]
                .copy_from_slice(&chunk_index.to_be_bytes());

            let ciphertext = aes_engine.encrypt(&chunk_nonce, &buffer[..bytes_read])?;
            output_file.write_all(&ciphertext)?;

            chunk_index = chunk_index.checked_add(1).ok_or_else(|| {
                std::io::Error::other("chunk counter overflow; input file exceeds supported size")
            })?;
        }

        Ok(())
    }
}
