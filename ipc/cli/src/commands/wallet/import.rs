// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Wallet import cli handler

use anyhow::bail;
use async_trait::async_trait;
use clap::{ArgGroup, Args};
use ipc_wallet::WalletType;
use std::fmt::Debug;
use std::str::FromStr;

use crate::{get_ipc_provider, CommandLineHandler, GlobalArguments};
use ipc_api::subnet_id::SubnetID;

pub(crate) struct WalletImport;

#[async_trait]
impl CommandLineHandler for WalletImport {
    type Arguments = WalletImportArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("import wallet with args: {:?}", arguments);

        let mut provider = get_ipc_provider(global)?;
        let wallet_type = WalletType::from_str(&arguments.wallet_type)?;

        if let (Some(subnet), Some(path)) = (&arguments.subnet, &arguments.path) {
            if wallet_type != WalletType::Btc {
                bail!("--subnet requires --wallet-type btc");
            }
            let path = std::path::absolute(path)?;
            let subnet = SubnetID::from_str(subnet)?;
            let pubkey = provider.import_validator_key(subnet, &path).await?;
            println!("{pubkey}");
            Ok(())
        } else if let Some(key) = &arguments.private_key {
            match wallet_type {
                WalletType::Evm => println!(
                    "{:?}",
                    provider.import_evm_key_from_privkey(key)?.to_string()
                ),
                WalletType::Fvm => bail!("--private-key not supported by --wallet-type=fvm"),
                WalletType::Btc => println!(
                    "{:?}",
                    provider.import_btc_key_from_privkey(key)?.to_string()
                ),
            }
            Ok(())
        } else {
            // Get keyinfo from file or stdin
            let keyinfo = if arguments.path.is_some() {
                std::fs::read_to_string(arguments.path.as_ref().unwrap())?
            } else {
                // FIXME: Accept keyinfo from stdin
                bail!("stdin not supported yet")
            };

            match wallet_type {
                WalletType::Fvm => println!("{:?}", provider.import_fvm_key(&keyinfo)?),
                WalletType::Evm => {
                    let key = provider
                        .import_evm_key_from_privkey(&keyinfo)
                        .or_else(|_| provider.import_evm_key_from_json(&keyinfo))?;

                    println!("{:?}", key.to_string())
                }
                WalletType::Btc => {
                    let key = provider
                        .import_btc_key_from_privkey(&keyinfo)
                        .or_else(|_| provider.import_btc_key_from_json(&keyinfo))?;

                    println!("{:?}", key.to_string())
                }
            };
            Ok(())
        }
    }
}

#[derive(Debug, Args)]
#[command(about = "Import a key into the agent's wallet")]
#[clap(group(ArgGroup::new("key_source")
.required(true)
.multiple(false)
.args(&["path", "private_key"]),
))]
pub(crate) struct WalletImportArgs {
    #[arg(long, help = "The type of the wallet, i.e. fvm, evm, btc")]
    pub wallet_type: String,
    #[arg(
        long,
        group = "key_source",
        help = "Path of key info file for the key to import"
    )]
    pub path: Option<String>,
    #[arg(
        long,
        group = "key_source",
        help = "The evm private key to import if path is not specified"
    )]
    pub private_key: Option<String>,
    #[arg(
        long,
        requires = "path",
        conflicts_with = "private_key",
        help = "The subnet whose validator key the provider of its parent stores, from --path"
    )]
    pub subnet: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, FromArgMatches};

    fn parse(arguments: &[&str]) -> Result<WalletImportArgs, clap::Error> {
        let matches = WalletImportArgs::augment_args(Command::new("import"))
            .try_get_matches_from(arguments)?;
        WalletImportArgs::from_arg_matches(&matches)
    }

    #[test]
    fn validator_key_import_takes_the_subnet_and_the_key_file() {
        let subnet = format!(
            "/r0/{}",
            fvm_shared::address::Address::new_delegated(10, &[1; 20]).unwrap()
        );
        let args = parse(&[
            "import",
            "--wallet-type",
            "btc",
            "--subnet",
            &subnet,
            "--path",
            "/keys/validator.key",
        ])
        .unwrap();

        assert_eq!(args.wallet_type, "btc");
        assert_eq!(args.subnet.as_deref(), Some(subnet.as_str()));
        assert_eq!(args.path.as_deref(), Some("/keys/validator.key"));
        assert!(args.private_key.is_none());
    }

    #[test]
    fn validator_key_import_without_one_key_file_or_a_wallet_type_is_refused() {
        let cases: &[(&str, &[&str])] = &[
            (
                "missing wallet type",
                &["import", "--subnet", "/r0/subnet", "--path", "key"],
            ),
            (
                "missing path",
                &["import", "--wallet-type", "btc", "--subnet", "/r0/subnet"],
            ),
            (
                "inline key instead of path",
                &[
                    "import",
                    "--wallet-type",
                    "btc",
                    "--subnet",
                    "/r0/subnet",
                    "--private-key",
                    "01",
                ],
            ),
            (
                "two key sources",
                &[
                    "import",
                    "--wallet-type",
                    "btc",
                    "--subnet",
                    "/r0/subnet",
                    "--path",
                    "key",
                    "--private-key",
                    "01",
                ],
            ),
            (
                "missing subnet value",
                &[
                    "import",
                    "--wallet-type",
                    "btc",
                    "--subnet",
                    "--path",
                    "key",
                ],
            ),
            (
                "missing path value",
                &[
                    "import",
                    "--wallet-type",
                    "btc",
                    "--subnet",
                    "/r0/subnet",
                    "--path",
                ],
            ),
        ];
        for (name, arguments) in cases {
            assert!(parse(arguments).is_err(), "{name}");
        }
    }
}
