// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! This mod contains the different command line implementations.

mod checkpoint;
mod config;
mod crossmsg;
// mod daemon;
mod subnet;
mod util;
mod validator;
mod wallet;

use crate::commands::checkpoint::CheckpointCommandsArgs;
use crate::commands::crossmsg::CrossMsgsCommandsArgs;
use crate::commands::util::UtilCommandsArgs;
use crate::GlobalArguments;
use anyhow::{anyhow, Context, Result};

use clap::{Command, CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Generator, Shell};
use fvm_shared::econ::TokenAmount;
use ipc_api::ethers_address_to_fil_address;

use fvm_shared::address::set_current_network;
use ipc_api::subnet::BtcFee;
use ipc_api::subnet_id::SubnetID;
use ipc_provider::config::{Config, Subnet};
use ipc_provider::manager::NeedsConfirmation;
use std::fmt::Debug;
use std::io::{self, IsTerminal};
use std::path::Path;
use std::str::FromStr;

use crate::commands::config::ConfigCommandsArgs;
use crate::commands::validator::ValidatorCommandsArgs;
use crate::commands::wallet::WalletCommandsArgs;
use subnet::SubnetCommandsArgs;

/// We only support up to 9 decimal digits for transaction
const FIL_AMOUNT_NANO_DIGITS: u32 = 9;

/// The collection of all subcommands to be called, see clap's documentation for usage. Internal
/// to the current mode. Register a new command accordingly.
#[derive(Debug, Subcommand)]
enum Commands {
    // Daemon(LaunchDaemonArgs),
    Config(ConfigCommandsArgs),
    Subnet(SubnetCommandsArgs),
    Wallet(WalletCommandsArgs),
    CrossMsg(CrossMsgsCommandsArgs),
    Checkpoint(CheckpointCommandsArgs),
    Util(UtilCommandsArgs),
    Validator(ValidatorCommandsArgs),
}

#[derive(Debug, Parser)]
#[command(
    name = "ipc-agent",
    about = "The IPC agent command line tool",
    version = "v0.0.1"
)]
#[command(propagate_version = true, arg_required_else_help = true)]
struct IPCAgentCliCommands {
    // If provided, outputs the completion file for given shell
    #[arg(long = "cli-autocomplete-gen", value_enum)]
    generator: Option<Shell>,
    #[clap(flatten)]
    global_params: GlobalArguments,
    #[command(subcommand)]
    command: Option<Commands>,
}

/// A version of options that does partial matching on the arguments, with its only interest
/// being the capture of global parameters that need to take effect first, before we parse [Options],
/// because their value affects how others arse parsed.
///
/// This one doesn't handle `--help` or `help` so that it is passed on to the next parser,
/// where the full set of commands and arguments can be printed properly.
#[derive(Parser, Debug)]
#[command(version, disable_help_flag = true)]
struct GlobalOptions {
    #[command(flatten)]
    global_params: GlobalArguments,

    /// Capture all the normal commands, basically to ingore them.
    #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
    pub cmd: Vec<String>,
}

/// The `cli` method exposed to handle all the cli commands, ideally from main.
///
/// # Examples
/// Sample usage:
/// ```ignore
/// # to start the daemon with
/// ipc-client daemon ./config/template.toml
/// ```
///
/// To register a new command, add the command to
/// ```ignore
/// pub async fn cli() {
///
///     // ... other code
///
///     let r = match &args.command {
///         // ... other existing commands
///         Commands::NewCommand => NewCommand::handle(n).await,
///     };
///
///     // ... other code
/// ```
/// Also add this type to Command enum.
/// ```ignore
/// enum Commands {
///     NewCommand(NewCommandArgs),
/// }
/// ```
pub async fn cli() -> anyhow::Result<()> {
    let global = GlobalOptions::parse();
    set_current_network(global.global_params.network());

    // parse the arguments
    let args = IPCAgentCliCommands::parse();

    if let Some(generator) = args.generator {
        let mut cmd = IPCAgentCliCommands::command();
        print_completions(generator, &mut cmd);
        Ok(())
    } else {
        let global = &args.global_params;
        if let Some(c) = &args.command {
            let r = match &c {
                // Commands::Daemon(args) => LaunchDaemon::handle(global, args).await,
                Commands::Config(args) => args.handle(global).await,
                Commands::Subnet(args) => args.handle(global).await,
                Commands::CrossMsg(args) => args.handle(global).await,
                Commands::Wallet(args) => args.handle(global).await,
                Commands::Checkpoint(args) => args.handle(global).await,
                Commands::Util(args) => args.handle(global).await,
                Commands::Validator(args) => args.handle(global).await,
            };

            r.with_context(|| format!("error processing command {:?}", args.command))
        } else {
            Ok(())
        }
    }
}

fn print_completions<G: Generator>(gen: G, cmd: &mut Command) {
    generate(gen, cmd, cmd.get_name().to_string(), &mut io::stdout());
}

pub(crate) fn get_ipc_provider(global: &GlobalArguments) -> Result<ipc_provider::IpcProvider> {
    ipc_provider::IpcProvider::new_from_config(global.config_path())
}

pub(crate) fn f64_to_token_amount(f: f64) -> anyhow::Result<TokenAmount> {
    // no rounding, just the integer part
    let nano = f64::trunc(f * (10u64.pow(FIL_AMOUNT_NANO_DIGITS) as f64));
    Ok(TokenAmount::from_nano(nano as u128))
}

/// Receives a f/eth-address as an input and returns the corresponding
/// filecoin or delegated address, respectively
pub(crate) fn require_fil_addr_from_str(s: &str) -> anyhow::Result<fvm_shared::address::Address> {
    let addr = match fvm_shared::address::Address::from_str(s) {
        Err(_) => {
            // see if it is an eth address
            let addr = ethers::types::Address::from_str(s)?;
            ethers_address_to_fil_address(&addr)?
        }
        Ok(addr) => addr,
    };
    Ok(addr)
}

/// `--fee-rate` and `--yes` of a command that submits a Bitcoin transaction paid by the wallet or
/// an exit transaction.
#[derive(Debug, Clone, Copy, clap::Args)]
pub struct FeeArgs {
    #[arg(
        long,
        value_name = "SAT/VB",
        help = "The fee rate of the transaction (in whole sat/vB)"
    )]
    pub fee_rate: Option<u64>,
    #[arg(long, help = "Confirm a high fee or a join near the cutoff in advance")]
    pub yes: bool,
}

impl FeeArgs {
    /// The fee of the first request.
    pub fn first(&self) -> BtcFee {
        BtcFee {
            fee_rate: self.fee_rate,
            confirm: self.yes,
        }
    }

    /// The fee of the request sent again after `error`. On an error that needs the confirmation,
    /// shows `error` and asks `Send anyway? [y/N]` on a terminal: on yes, the confirmation at the
    /// fee rate of the error. Otherwise `error`.
    pub fn again(&self, error: anyhow::Error) -> Result<BtcFee> {
        let stdin = io::stdin();
        let terminal = stdin.is_terminal().then(|| stdin.lock());
        self.again_with(error, terminal)
    }

    /// `again` reading the answer from `terminal`, `None` without a terminal.
    fn again_with(
        &self,
        error: anyhow::Error,
        terminal: Option<impl io::BufRead>,
    ) -> Result<BtcFee> {
        let fee_rate = error
            .downcast_ref::<NeedsConfirmation>()
            .map(|e| e.fee_rate);
        let (Some(fee_rate), Some(mut terminal)) = (fee_rate, terminal) else {
            return Err(error);
        };
        println!("{error}");
        print!("Send anyway? [y/N] ");
        io::Write::flush(&mut io::stdout())?;
        let mut answer = String::new();
        terminal.read_line(&mut answer)?;
        match answer.trim().to_lowercase().as_str() {
            "y" | "yes" => Ok(BtcFee {
                fee_rate: Some(fee_rate),
                confirm: true,
            }),
            _ => Err(error),
        }
    }
}

/// Get the subnet configuration from the config path
pub(crate) fn get_subnet_config(
    config_path: impl AsRef<Path>,
    subnet: &SubnetID,
) -> Result<Subnet> {
    let config = Config::from_file(&config_path)?;
    Ok(config
        .subnets
        .get(subnet)
        .ok_or_else(|| anyhow!("{subnet} is not configured"))?
        .clone())
}

#[cfg(test)]
mod tests {
    use crate::{f64_to_token_amount, FeeArgs};
    use clap::{Args, Parser};
    use fvm_shared::econ::TokenAmount;
    use ipc_api::subnet::BtcFee;
    use ipc_provider::manager::NeedsConfirmation;

    #[test]
    fn test_amount() {
        let amount = f64_to_token_amount(1000000.1f64).unwrap();
        assert_eq!(amount, TokenAmount::from_nano(1000000100000000u128));
    }

    #[derive(Debug, Parser)]
    struct Command {
        #[command(flatten)]
        fee: FeeArgs,
    }

    #[test]
    fn fee_rate_is_a_whole_number_of_sat_per_vb_and_yes_confirms_in_the_first_request() {
        let parse = |args: &[&str]| Command::try_parse_from([&["x"], args].concat());
        let max = u64::MAX.to_string();
        let cases: &[(&[&str], Option<u64>, bool)] = &[
            (&[], None, false),
            (&["--fee-rate", "1"], Some(1), false),
            (&["--fee-rate", "5"], Some(5), false),
            (&["--fee-rate", "100"], Some(100), false),
            (&["--fee-rate", "101"], Some(101), false),
            (&["--fee-rate", max.as_str()], Some(u64::MAX), false),
            (&["--yes"], None, true),
            (&["--fee-rate", "7", "--yes"], Some(7), true),
            (&["--fee-rate", "177", "--yes"], Some(177), true),
        ];
        for (args, fee_rate, confirm) in cases {
            assert_eq!(
                parse(args).unwrap().fee.first(),
                BtcFee {
                    fee_rate: *fee_rate,
                    confirm: *confirm
                },
                "{args:?}"
            );
        }
        for bad in ["-1", "2.5", "1e2", "NaN"] {
            assert!(parse(&["--fee-rate", bad]).is_err(), "{bad}");
        }
    }

    fn has_fee_args<A: Args>() -> bool {
        let command = A::augment_args(clap::Command::new("x"));
        ["fee-rate", "yes"]
            .iter()
            .all(|long| command.get_arguments().any(|a| a.get_long() == Some(long)))
    }

    #[test]
    fn commands_of_wallet_paid_transactions_and_of_the_exit_transaction_take_the_fee_args() {
        use crate::commands::crossmsg::fund::BtcFundArgs;
        use crate::commands::subnet::{create::BtcArgs, join::*, unilateral_exit::*};
        assert!(has_fee_args::<BtcArgs>());
        assert!(has_fee_args::<BtcJoinArgs>());
        assert!(has_fee_args::<BtcStakeArgs>());
        assert!(has_fee_args::<JoinUeArgs>());
        assert!(has_fee_args::<UnstakeUeArgs>());
        assert!(has_fee_args::<BtcFundArgs>());
    }

    fn needs_confirmation(condition: &str) -> anyhow::Error {
        NeedsConfirmation {
            fee_rate: 120,
            message: format!(
                "JSON-RPC error: code=-32006, message=needs the confirmation: {condition}"
            ),
        }
        .into()
    }

    #[test]
    fn a_high_fee_or_a_join_near_the_cutoff_is_sent_again_on_yes_with_the_confirmation_and_the_fee_rate_of_the_error(
    ) {
        for fee_rate in [None, Some(5)] {
            let fee = FeeArgs {
                fee_rate,
                yes: false,
            };
            for condition in ["fee rate above 100 sat/vB", "join near the cutoff"] {
                let error = || needs_confirmation(condition);
                for answer in ["y\n", "Y\n", "yes\n", "YES\n"] {
                    assert_eq!(
                        fee.again_with(error(), Some(answer.as_bytes())).unwrap(),
                        BtcFee {
                            fee_rate: Some(120),
                            confirm: true
                        },
                        "{condition}: {answer:?}"
                    );
                }
                // Another answer, or the end of the input
                for answer in [
                    "",
                    "\n",
                    "n\n",
                    "N\n",
                    "no\n",
                    "yesterday\n",
                    "true\n",
                    "send\n",
                ] {
                    let error = fee
                        .again_with(error(), Some(answer.as_bytes()))
                        .unwrap_err();
                    assert!(error.to_string().contains(condition), "{answer:?}");
                    assert_eq!(
                        error.downcast_ref::<NeedsConfirmation>().unwrap().fee_rate,
                        120
                    );
                }
                // Without a terminal
                let error = fee.again_with(error(), None::<&[u8]>).unwrap_err();
                assert_eq!(
                    error.downcast_ref::<NeedsConfirmation>().unwrap().fee_rate,
                    120,
                    "{condition}"
                );
            }
        }
        // Another error
        let fee = FeeArgs {
            fee_rate: None,
            yes: false,
        };
        let error = fee
            .again_with(anyhow::anyhow!("refused"), Some(&b"y\n"[..]))
            .unwrap_err();
        assert_eq!(error.to_string(), "refused");
    }

    /// The test that `the_confirmation_question_follows_the_error_on_a_terminal_only` runs in a
    /// child process, to read its output.
    const CONFIRMATION_CHILD: &str = "IPC_CLI_CONFIRMATION_CHILD";

    /// On a terminal the error is shown, then `Send anyway? [y/N]`; without a terminal neither.
    #[test]
    fn the_confirmation_question_follows_the_error_on_a_terminal_only() {
        let test = "the_confirmation_question_follows_the_error_on_a_terminal_only";
        if let Ok(case) = std::env::var(CONFIRMATION_CHILD) {
            let (condition, terminal) = case.split_once(',').unwrap();
            let terminal = (terminal == "terminal").then_some(&b"y\n"[..]);
            let fee = FeeArgs {
                fee_rate: None,
                yes: false,
            };
            let result = fee.again_with(needs_confirmation(condition), terminal);
            assert_eq!(result.is_ok(), terminal.is_some());
            eprintln!("confirmation child completed");
            return;
        }
        let module = module_path!().split_once("::").unwrap().1;
        for condition in ["fee rate above 100 sat/vB", "join near the cutoff"] {
            for terminal in ["terminal", "none"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
                    .env(CONFIRMATION_CHILD, format!("{condition},{terminal}"))
                    .stdin(std::process::Stdio::null())
                    .output()
                    .unwrap();
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(output.status.success(), "{text}");
                assert!(text.contains("confirmation child completed"), "{text}");
                let question = text.find("Send anyway? [y/N]");
                if terminal == "terminal" {
                    let error = text.find(condition).expect("the error is shown");
                    assert!(question.is_some_and(|q| error < q), "{text}");
                } else {
                    assert!(question.is_none(), "{text}");
                }
            }
        }
    }
}
