#![allow(unused_variables)]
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
            let Ok(encryption_result) = e.encrypt(input.as_path(), output.as_path()) else {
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
            let Ok(decryption_result) = d.decrypt(input.as_path(), output.as_path()) else {
                panic!("Failed to decrypt file");
            };
            Ok(())
        }
        Command::GenKeys { dir, name } => {
            let key_pair = key_manager::generate_key()?;
            key_manager::save_keys(key_pair, dir, &name)?;
            Ok(())
        }
    }
}
