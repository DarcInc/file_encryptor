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

use std::fs;
use std::fs::exists;
use std::path::PathBuf;
use log::warn;
use rsa::{RsaPrivateKey, RsaPublicKey};
use rsa::pkcs8::{LineEnding, DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};

const DEFAULT_PATH : &str = ".encryptor/keys";
const DEFAULT_KEY_SIZE : usize = 4096;

pub fn generate_key() -> Result<RsaPrivateKey, Box<dyn std::error::Error>> {
    let mut rng = rand::rng();
    Ok(RsaPrivateKey::new(&mut rng, DEFAULT_KEY_SIZE)?)
}

fn key_files(path : Option<PathBuf>, name : &str) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let root_directory_path = path.unwrap_or(DEFAULT_PATH.into());

    fs::create_dir_all(&root_directory_path)?;

    let private_key_path = root_directory_path.join(format!("{}.key", name));
    let public_key_path = root_directory_path.join(format!("{}_pub.key", name));

    Ok((private_key_path, public_key_path))
}

pub fn save_keys(keys : RsaPrivateKey, path : Option<PathBuf>, name : &str) -> Result<(), Box<dyn std::error::Error>> {
    let (private_key_path, public_key_path) = key_files(path, name)?;

    keys.write_pkcs8_pem_file(private_key_path, LineEnding::LF)?;
    keys.to_public_key().write_public_key_pem_file(public_key_path, LineEnding::LF)?;

    Ok(())
}

pub fn load_private_key(path : Option<PathBuf>, name : &str) -> Result<Option<RsaPrivateKey>, Box<dyn std::error::Error>> {
    let root_directory_path = path.unwrap_or(DEFAULT_PATH.into());

    if !exists(&root_directory_path)? {
        warn!("Unable to load private key, path {:?} does not exist", &root_directory_path);
        return Ok(None);
    }

    let file_path = root_directory_path.join(format!("{}.key", name));
    if !exists(&file_path)? {
        warn!("Unable to load private key, file {:?} does not exist", &file_path);
        return Ok(None);
    }

    let private_key = RsaPrivateKey::read_pkcs8_pem_file(file_path)?;
    Ok(Some(private_key))
}

pub fn load_public_key(path : Option<PathBuf>, name : &str) -> Result<Option<RsaPublicKey>, Box<dyn std::error::Error>> {
    let root_directory_path = path.unwrap_or(DEFAULT_PATH.into());

    if !exists(&root_directory_path)? {
        warn!("Unable to load private key, path {:?} does not exist", &root_directory_path);
        return Ok(None);
    }

    let file_path = root_directory_path.join(format!("{}_pub.key", name));
    if !exists(&file_path)? {
        warn!("Unable to load private key, file {:?} does not exist", &file_path);
        return Ok(None);
    }

    let public_key = RsaPublicKey::read_public_key_pem_file(file_path)?;

    Ok(Some(public_key))
}

