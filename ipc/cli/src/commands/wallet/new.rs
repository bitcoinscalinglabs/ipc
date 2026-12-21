// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Wallet new cli handler

use anyhow::{bail, Context};
use async_trait::async_trait;
use clap::Args;
use ipc_provider::lotus::message::wallet::WalletKeyType;
use ipc_wallet::WalletType;
use std::fmt::Debug;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use super::EOTS;
use crate::{get_ipc_provider, CommandLineHandler, GlobalArguments};

pub(crate) struct WalletNew;

#[async_trait]
impl CommandLineHandler for WalletNew {
    type Arguments = WalletNewArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("create new wallet with args: {:?}", arguments);

        if arguments.wallet_type == EOTS {
            let (Some(key), Some(seed)) = (&arguments.path, &arguments.nonce_seed_path) else {
                bail!("--wallet-type eots requires --path and --nonce-seed-path");
            };
            println!("{}", new_eots_key(Path::new(key), Path::new(seed))?);
            return Ok(());
        }
        if arguments.path.is_some() {
            bail!("--path and --nonce-seed-path require --wallet-type eots");
        }

        let provider = get_ipc_provider(global)?;

        let wallet_type = WalletType::from_str(&arguments.wallet_type)?;
        match wallet_type {
            WalletType::Evm => {
                let new_key = provider.new_evm_key()?;
                println!("Created IPC wallet with address: {new_key}");
            }
            WalletType::Fvm => {
                let tp = WalletKeyType::from_str(
                    &arguments
                        .key_type
                        .clone()
                        .expect("fvm key type not specified"),
                )?;
                println!("{:?}", provider.new_fvm_key(tp)?)
            }
            WalletType::Btc => {
                let new_key = provider.new_btc_key()?;
                println!("Created IPC wallet with address: {new_key}");
            }
        };

        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(about = "Create new IPC wallet")]
pub(crate) struct WalletNewArgs {
    #[arg(
        long,
        help = "The fvm key type of the wallet (secp256k1, bls, secp256k1-ledger), only for fvm wallet type"
    )]
    pub key_type: Option<String>,
    #[arg(long, help = "The type of the wallet, i.e. fvm, evm, btc, eots")]
    pub wallet_type: String,
    #[arg(
        long,
        required_if_eq("wallet_type", EOTS),
        requires = "nonce_seed_path",
        help = "The file to write the EOTS secret key to, only for eots wallet type"
    )]
    pub path: Option<String>,
    #[arg(
        long,
        requires = "path",
        help = "The file to write the nonce seed of the EOTS key to, only for eots wallet type"
    )]
    pub nonce_seed_path: Option<String>,
}

/// Writes a random EOTS secret key to `key` and a random nonce seed to `seed`, each as 64 hex
/// characters readable by the owner only, and returns `pk_eots` in hex. Writes nothing when
/// either file exists.
fn new_eots_key(key: &Path, seed: &Path) -> anyhow::Result<String> {
    for path in [key, seed] {
        if path.exists() {
            bail!("{} exists: nothing written", path.display());
        }
    }
    let secret_key = libsecp256k1::SecretKey::random(&mut rand::thread_rng());
    let nonce_seed: [u8; 32] = rand::random();
    write_new_file(seed, &hex::encode(nonce_seed))?;
    write_new_file(key, &hex::encode(secret_key.serialize()))?;
    let public_key = libsecp256k1::PublicKey::from_secret_key(&secret_key);
    Ok(hex::encode(&public_key.serialize_compressed()[1..]))
}

/// Writes `hex` and a newline to the new file `path`, readable by the owner only.
fn write_new_file(path: &Path, hex: &str) -> anyhow::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| writeln!(file, "{hex}"))
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, FromArgMatches};
    use std::os::unix::fs::PermissionsExt;

    fn parse(arguments: &[&str]) -> Result<WalletNewArgs, clap::Error> {
        let matches =
            WalletNewArgs::augment_args(Command::new("new")).try_get_matches_from(arguments)?;
        WalletNewArgs::from_arg_matches(&matches)
    }

    #[test]
    fn eots_key_generation_takes_the_key_file_and_the_seed_file() {
        let args = parse(&[
            "new",
            "--wallet-type",
            "eots",
            "--path",
            "eots.sk",
            "--nonce-seed-path",
            "eots.seed",
        ])
        .unwrap();
        assert_eq!(args.wallet_type, "eots");
        assert_eq!(args.path.as_deref(), Some("eots.sk"));
        assert_eq!(args.nonce_seed_path.as_deref(), Some("eots.seed"));
        assert!(parse(&["new", "--wallet-type", "btc"])
            .unwrap()
            .path
            .is_none());

        let cases: &[(&str, &[&str])] = &[
            ("missing both files", &["new", "--wallet-type", "eots"]),
            (
                "missing seed file",
                &["new", "--wallet-type", "eots", "--path", "eots.sk"],
            ),
            (
                "missing key file",
                &["new", "--wallet-type", "eots", "--nonce-seed-path", "s"],
            ),
            (
                "missing path value",
                &[
                    "new",
                    "--wallet-type",
                    "eots",
                    "--path",
                    "--nonce-seed-path",
                    "s",
                ],
            ),
        ];
        for (name, arguments) in cases {
            assert!(parse(arguments).is_err(), "{name}");
        }
    }

    #[test]
    fn eots_key_generation_writes_both_files_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let (key, seed) = (dir.path().join("eots.sk"), dir.path().join("eots.seed"));
        let pk_eots = new_eots_key(&key, &seed).unwrap();

        let read = |path: &Path| {
            let text = std::fs::read_to_string(path).unwrap();
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            hex::decode(text.trim()).unwrap()
        };
        let (key_bytes, seed_bytes) = (read(&key), read(&seed));
        assert_eq!((key_bytes.len(), seed_bytes.len()), (32, 32));
        assert_ne!(key_bytes, seed_bytes);
        let secret_key = libsecp256k1::SecretKey::parse_slice(&key_bytes).unwrap();
        let public_key = libsecp256k1::PublicKey::from_secret_key(&secret_key);
        assert_eq!(
            pk_eots,
            hex::encode(&public_key.serialize_compressed()[1..])
        );
        assert_eq!(pk_eots.len(), 64);
    }

    #[test]
    fn eots_key_generation_refuses_existing_files_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (key, seed) = (dir.path().join("eots.sk"), dir.path().join("eots.seed"));
        for existing in [&key, &seed] {
            std::fs::write(existing, "kept").unwrap();
            let refused = new_eots_key(&key, &seed).unwrap_err();
            assert!(refused.to_string().contains("exists"), "{refused}");
            assert_eq!(std::fs::read_to_string(existing).unwrap(), "kept");
            let other = if existing == &key { &seed } else { &key };
            assert!(!other.exists(), "nothing written");
            std::fs::remove_file(existing).unwrap();
        }
    }
}
