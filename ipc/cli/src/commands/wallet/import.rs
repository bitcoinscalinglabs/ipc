// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Wallet import cli handler

use anyhow::bail;
use async_trait::async_trait;
use clap::{ArgGroup, Args};
use ipc_wallet::WalletType;
use std::fmt::Debug;
use std::str::FromStr;

use super::EOTS;
use crate::{get_ipc_provider, CommandLineHandler, GlobalArguments};
use ipc_api::subnet_id::SubnetID;

pub(crate) struct WalletImport;

#[async_trait]
impl CommandLineHandler for WalletImport {
    type Arguments = WalletImportArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("import wallet with args: {:?}", arguments);

        let mut provider = get_ipc_provider(global)?;
        if arguments.wallet_type == EOTS {
            let (Some(subnet), Some(path), Some(seed)) = (
                &arguments.subnet,
                &arguments.path,
                &arguments.nonce_seed_path,
            ) else {
                bail!("--wallet-type eots requires --subnet, --path and --nonce-seed-path");
            };
            let pk_eots = provider
                .import_eots_key(
                    SubnetID::from_str(subnet)?,
                    &std::path::absolute(path)?,
                    &std::path::absolute(seed)?,
                )
                .await?;
            println!("{pk_eots}");
            return Ok(());
        }
        if arguments.nonce_seed_path.is_some() {
            bail!("--nonce-seed-path requires --wallet-type eots");
        }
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
    #[arg(long, help = "The type of the wallet, i.e. fvm, evm, btc, eots")]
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
        required_if_eq("wallet_type", EOTS),
        help = "The subnet whose validator key (btc) or EOTS key (eots) the provider of its parent stores, from --path"
    )]
    pub subnet: Option<String>,
    #[arg(
        long,
        requires = "subnet",
        required_if_eq("wallet_type", EOTS),
        help = "The file of the nonce seed of the EOTS key, only for eots wallet type"
    )]
    pub nonce_seed_path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, FromArgMatches};
    use std::sync::{Arc, Mutex};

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
    fn eots_key_import_takes_the_subnet_the_key_file_and_the_seed_file() {
        let args = parse(&[
            "import",
            "--wallet-type",
            "eots",
            "--subnet",
            "/r0/subnet",
            "--path",
            "eots.sk",
            "--nonce-seed-path",
            "eots.seed",
        ])
        .unwrap();
        assert_eq!(args.wallet_type, "eots");
        assert_eq!(args.subnet.as_deref(), Some("/r0/subnet"));
        assert_eq!(args.path.as_deref(), Some("eots.sk"));
        assert_eq!(args.nonce_seed_path.as_deref(), Some("eots.seed"));

        let eots = ["import", "--wallet-type", "eots"];
        let cases: &[(&str, &[&str])] = &[
            (
                "missing seed file",
                &["--subnet", "/r0/subnet", "--path", "eots.sk"],
            ),
            (
                "missing subnet",
                &["--path", "eots.sk", "--nonce-seed-path", "eots.seed"],
            ),
            (
                "missing key file",
                &["--subnet", "/r0/subnet", "--nonce-seed-path", "eots.seed"],
            ),
            (
                "inline key instead of the key file",
                &[
                    "--subnet",
                    "/r0/subnet",
                    "--private-key",
                    "01",
                    "--nonce-seed-path",
                    "eots.seed",
                ],
            ),
        ];
        for (name, arguments) in cases {
            let arguments: Vec<&str> = eots.iter().chain(arguments.iter()).copied().collect();
            assert!(parse(&arguments).is_err(), "{name}");
        }
        assert!(
            parse(&[
                "import",
                "--wallet-type",
                "btc",
                "--path",
                "k",
                "--nonce-seed-path",
                "s"
            ])
            .is_err(),
            "a seed file without a subnet"
        );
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

    /// A provider that answers every call with `answer`; returns its URL and the calls it got.
    fn provider_mock(answer: serde_json::Value) -> (url::Url, Arc<Mutex<Vec<serde_json::Value>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let handler = move |axum::Json(call): axum::Json<serde_json::Value>| {
            let mut answer = answer.clone();
            answer["id"] = call["id"].clone();
            recorded.lock().unwrap().push(call);
            async move { axum::Json(answer) }
        };
        let app = axum::Router::new().route("/", axum::routing::post(handler));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(
            axum::Server::from_tcp(listener)
                .unwrap()
                .serve(app.into_make_service()),
        );
        (url.parse().unwrap(), calls)
    }

    /// The import of `eots.sk` and `eots.seed` in `dir`, given by paths relative to the current
    /// directory, with a configuration whose parent subnet has its provider at `provider`.
    async fn eots_import(
        dir: &std::path::Path,
        provider: url::Url,
    ) -> (GlobalArguments, WalletImportArgs) {
        use ipc_provider::config::subnet::{BTCSubnet, Subnet, SubnetConfig};
        use ipc_provider::config::Config;
        let child = fvm_shared::address::Address::new_delegated(10, &[1; 20]).unwrap();
        let subnet = SubnetID::from_str(&format!("/b4/{child}")).unwrap();
        let mut config = Config::new();
        let wallets = dir.join("wallets");
        std::fs::create_dir(&wallets).unwrap();
        config.keystore_path = Some(wallets.display().to_string());
        config.add_subnet(Subnet {
            id: subnet.parent().unwrap(),
            config: SubnetConfig::Btc(BTCSubnet {
                provider_http: provider,
                provider_timeout: Some(std::time::Duration::from_secs(2)),
                auth_token: None,
            }),
        });
        let config_path = dir.join("config.toml");
        config.write_to_file_async(&config_path).await.unwrap();
        let key = dir.join("eots.sk");
        let seed = dir.join("eots.seed");
        std::fs::write(&key, format!("{:064x}", 2)).unwrap();
        std::fs::write(&seed, "03".repeat(32)).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let relative =
            |path: &std::path::Path| path.strip_prefix(&cwd).unwrap().display().to_string();
        (
            GlobalArguments {
                config_path: Some(config_path.display().to_string()),
                _network: fvm_shared::address::Network::Testnet,
                __network: None,
            },
            WalletImportArgs {
                wallet_type: "eots".into(),
                path: Some(relative(&key)),
                private_key: None,
                subnet: Some(subnet.to_string()),
                nonce_seed_path: Some(relative(&seed)),
            },
        )
    }

    #[tokio::test]
    async fn eots_key_import_sends_the_absolute_paths_to_the_provider() {
        let dir = tempfile::TempDir::new_in(std::env::current_dir().unwrap()).unwrap();
        let (url, calls) = provider_mock(serde_json::json!({"jsonrpc": "2.0", "result": {
            "pk_eots": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        }}));
        let (global, args) = eots_import(dir.path(), url).await;

        WalletImport::handle(&global, &args).await.unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["method"], "importeotskey");
        assert_eq!(
            calls[0]["params"]["subnet_id"],
            args.subnet.as_deref().unwrap()
        );
        for (field, name) in [("path", "eots.sk"), ("nonce_seed_path", "eots.seed")] {
            let sent = std::path::Path::new(calls[0]["params"][field].as_str().unwrap());
            assert!(sent.is_absolute());
            assert_eq!(sent, dir.path().join(name).canonicalize().unwrap());
        }
    }

    #[tokio::test]
    async fn eots_key_import_fails_when_the_provider_refuses_it() {
        let dir = tempfile::TempDir::new_in(std::env::current_dir().unwrap()).unwrap();
        let (url, calls) = provider_mock(serde_json::json!({"jsonrpc": "2.0", "error": {
            "code": -32602, "message": "EOTS key already held for this subnet"
        }}));
        let (global, args) = eots_import(dir.path(), url).await;

        let result = WalletImport::handle(&global, &args).await;

        assert!(result.is_err());
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["method"], "importeotskey");
    }
}
