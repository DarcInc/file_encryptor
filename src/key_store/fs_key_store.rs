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
//

use crate::key_store::KeyStore;
use log::{info, warn};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs;
use std::fs::{Permissions, create_dir_all, exists};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const KEY_FILE_EXTENSION: &str = "key";

/// The KeyStore implementation that returns keys stored on the file system.
pub struct FsKeyStore {
    root_directory: PathBuf,
}

#[derive(Debug)]
pub enum FsKeyStoreError {
    NoSuchDirectory(PathBuf),
    KeyStoreReadError(PathBuf),
    KeyStoreFileReadError(Box<dyn std::error::Error>),
    FileNotFoundError(PathBuf),
    KeystoreCrationFailed(PathBuf),
}

impl Display for FsKeyStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            FsKeyStoreError::NoSuchDirectory(dir) => {
                write!(
                    f,
                    "No keystore directory: {}",
                    dir.to_str().unwrap_or("<invalid path>")
                )
            }
            FsKeyStoreError::KeyStoreReadError(dir) => {
                write!(
                    f,
                    "Failed to read keystore directory: {}",
                    dir.to_str().unwrap_or("<invalid path>")
                )
            }
            FsKeyStoreError::KeyStoreFileReadError(original) => {
                write!(f, "Failed to read keystore file: {:?}", original)
            }
            FsKeyStoreError::FileNotFoundError(file_path) => {
                write!(f, "Key file does not exit {:?}", file_path)
            }
            FsKeyStoreError::KeystoreCrationFailed(dir) => {
                write!(f, "Unable to create keystore at {:?}", dir)
            }
        }
    }
}

impl Error for FsKeyStoreError {}

impl FsKeyStore {
    /// Create a new FsKeyStore with a given path.  At this point the path does not need to exist.
    /// If we write a new key to the store, we'll create the path, as necessary.
    pub fn new(root: &PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            root_directory: root.clone(),
        })
    }

    fn check_key_store_path(&self) -> Result<(), FsKeyStoreError> {
        match exists(&self.root_directory) {
            Ok(result) if result => Ok(()),
            Ok(_) => Err(FsKeyStoreError::NoSuchDirectory(
                self.root_directory.clone(),
            )),
            Err(err) => Err(FsKeyStoreError::KeyStoreFileReadError(Box::new(err))),
        }
    }

    fn ensure_keystore_path(&self) -> Result<(), FsKeyStoreError> {
        match exists(&self.root_directory) {
            Ok(result) if result => Ok(()),
            Ok(_) => match create_dir_all(&self.root_directory) {
                Ok(_) => {
                    match fs::set_permissions(&self.root_directory, Permissions::from_mode(0o700)) {
                        Ok(_) => Ok(()),
                        Err(_) => Err(FsKeyStoreError::KeystoreCrationFailed(
                            self.root_directory.clone(),
                        )),
                    }
                }
                _ => Err(FsKeyStoreError::KeystoreCrationFailed(
                    self.root_directory.clone(),
                )),
            },
            Err(err) => Err(FsKeyStoreError::KeyStoreFileReadError(Box::new(err))),
        }
    }

    fn check_key_file_exists(&self, file_path: &PathBuf) -> Result<(), FsKeyStoreError> {
        match exists(file_path) {
            Ok(result) if result => Ok(()),
            Ok(_) => Err(FsKeyStoreError::FileNotFoundError(file_path.clone())),
            Err(err) => Err(FsKeyStoreError::KeyStoreFileReadError(Box::new(err))),
        }
    }

    fn read_key_data(&self, file_path: &PathBuf) -> Result<String, Box<dyn Error>> {
        self.check_key_store_path()?;
        self.check_key_file_exists(&file_path)?;
        Ok(fs::read_to_string(file_path)?)
    }

    fn write_key_data(&self, file_path: &PathBuf, data: &str) -> Result<(), Box<dyn Error>> {
        self.ensure_keystore_path()?;
        fs::write(file_path, data.as_bytes())?;
        fs::set_permissions(file_path, Permissions::from_mode(0o400))?;
        Ok(())
    }
}

impl Clone for FsKeyStore {
    fn clone(&self) -> Self {
        Self {
            root_directory: self.root_directory.clone(),
        }
    }
}

impl KeyStore for FsKeyStore {
    fn list_keys(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut result: Vec<String> = vec![];

        self.check_key_store_path()?;

        let Ok(_) = self.root_directory.read_dir() else {
            warn!("Failed to read the contents of {:?}", self.root_directory);
            return Err(Box::new(FsKeyStoreError::KeyStoreReadError(
                self.root_directory.clone(),
            )));
        };

        for file in self.root_directory.read_dir()? {
            if let Ok(file) = file {
                let path = file.path();
                let Some(name) = path.file_stem() else {
                    warn!("Invalid file name {:?}", file.file_name());
                    continue;
                };

                let Some(name) = name.to_str() else {
                    warn!("Invalid file name {:?}", file.file_name());
                    continue;
                };

                let Some(extension) = path.extension() else {
                    warn!("Invalid or missing extension for {:?}", file.path());
                    continue;
                };

                let Some(extension) = extension.to_str() else {
                    warn!("Invalid UTF8 encoding for {:?}", extension);
                    continue;
                };

                info!("Found file {} with extension {}", name, extension);

                if extension.eq(KEY_FILE_EXTENSION) {
                    result.push(name.to_string());
                }
            }
        }

        Ok(result)
    }

    fn read_key(&self, key_name: &str) -> Result<String, Box<dyn Error>> {
        let file_path = self
            .root_directory
            .join(format!("{}.{}", key_name, KEY_FILE_EXTENSION));
        self.read_key_data(&file_path)
    }

    fn write_key(&self, key_name: &str, data: &str) -> Result<(), Box<dyn Error>> {
        let file_path = self
            .root_directory
            .join(format!("{}.{}", key_name, KEY_FILE_EXTENSION));
        self.write_key_data(&file_path, data)
    }
}
