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

use clap::{Parser, Subcommand};
use log::info;
use std::path::PathBuf;
use crate::decryptor::Decryptor;
use crate::encryptor::Encryptor;
use crate::key_manager::{load_private_key, load_public_key};

mod encryptor;
mod decryptor;
mod key_manager;

#[derive(Parser)]
#[command(name = "file_encryptor")]
struct Cli {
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
         dir: Option<PathBuf>,
     },
     /// Decrypt a file using the key
    Decrypt { 
         key_name: String, 
         input: PathBuf,
         output: PathBuf,
         dir: Option<PathBuf>,
     },
     /// Generate a new self-signed certificate
    GenKeys {
         #[arg(long)]
         dir:  Option<PathBuf>, 
         name: String,
    },
    ListKeys {
        dir: Option<PathBuf>,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let cli = Cli::parse();

    match cli.command {
        Command::Encrypt {
            key_name,
            input,
            output,
            dir,
        } => {
            info!(
                "Encrypting {:?} to {:?} using cert {:?}",
                input, output, key_name
            );
            let pubkey = load_public_key(dir, &key_name).expect("Should have encrypted");
            let Some(pubkey) = pubkey else {
                panic!("Failed to load public key");
            };

            let e = Encryptor::new(pubkey);
            let Ok(_encryption_result) = e.encrypt(input.as_path(), output.as_path()) else {
                panic!("Failed to encrypt file");
            };
            Ok(())
        }
        Command::Decrypt { key_name, input, output, dir } => {
            info!(
                "Decrypting {:?} to {:?} using key {:?}",
                input, output, key_name
            );

            let Ok(private_key) = load_private_key(dir, &key_name) else {
                panic!("Failed to load private key");
            };

            let Some(private_key) = private_key else {
                panic!("No private key found");
            };

            let d = Decryptor::new(private_key);
            let Ok(_decryption_result) = d.decrypt(input.as_path(), output.as_path()) else {
                panic!("Failed to decrypt file");
            };
            Ok(())
        }
        Command::GenKeys { dir, name } => {
            let key_pair = key_manager::generate_key()?;
            key_manager::save_keys(key_pair, dir, &name)?;
            Ok(())
        }
        Command::ListKeys { dir }=> {
            let keys = key_manager::list_keys(dir)?;

            for key in keys {
                println!("{}", key);
            }
            Ok(())
        }
    }
}
