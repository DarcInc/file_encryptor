#![allow(dead_code)]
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

