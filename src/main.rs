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

use crate::decryptor::Decryptor;
use crate::encryptor::Encryptor;
use crate::key_manager::KeyManger;
use crate::key_store::fs_key_store::FsKeyStore;
use clap::{Parser, Subcommand};
use log::info;
use std::env;
use std::path::PathBuf;

mod decryptor;
mod encryptor;
mod key_manager;
mod key_store;

#[derive(Parser)]
#[command(name = "file_encryptor")]
struct Cli {
    dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a file using the certificate
    Encrypt {
        key_name: String,
        input: PathBuf,
        output: PathBuf,
    },
    /// Decrypt a file using the key
    Decrypt {
        key_name: String,
        input: PathBuf,
        output: PathBuf,
    },
    /// Generate a new self-signed certificate
    GenKeys {
        #[arg(long)]
        name: String,
    },
    ListKeys,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let cli = Cli::parse();
    let path = cli
        .dir
        .unwrap_or_else(|| env::home_dir().unwrap().join(".keystore"));

    let key_store = FsKeyStore::new(&path)?;
    let manager = KeyManger::new(&key_store);

    match cli.command {
        Command::Encrypt {
            key_name,
            input,
            output,
        } => {
            info!(
                "Encrypting {:?} to {:?} using cert {:?}",
                input, output, key_name
            );
            let private_key = manager.load_key(&key_name).expect("Unable to load key");
            let public_key = private_key.to_public_key();

            let e = Encryptor::new(public_key);
            let Ok(_encryption_result) = e.encrypt(input.as_path(), output.as_path()) else {
                panic!("Failed to encrypt file");
            };
            Ok(())
        }
        Command::Decrypt {
            key_name,
            input,
            output,
        } => {
            info!(
                "Decrypting {:?} to {:?} using key {:?}",
                input, output, key_name
            );
            let private_key = manager.load_key(&key_name).expect("Unable to load key");

            let d = Decryptor::new(private_key);
            let Ok(_decryption_result) = d.decrypt(input.as_path(), output.as_path()) else {
                panic!("Failed to decrypt file");
            };
            Ok(())
        }
        Command::GenKeys { name } => {
            let key_pair = key_manager::generate_key()?;
            manager
                .save_key(&key_pair, &name)
                .expect("Failed to save new keys");
            Ok(())
        }
        Command::ListKeys => {
            let keys = manager.list_keys()?;

            for key in keys {
                println!("{}", key);
            }
            Ok(())
        }
    }
}
