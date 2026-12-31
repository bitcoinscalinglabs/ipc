use crate::{f64_to_token_amount, FeeArgs};
use axum::{extract::State, routing::post, Json, Router};
use clap::{Args, Parser};
use fvm_shared::econ::TokenAmount;
use ipc_api::subnet::BtcFee;
use ipc_api::{ethers_address_to_fil_address, subnet_id::SubnetID};
use ipc_provider::config::{
    subnet::{BTCSubnet, EVMSubnet, SubnetConfig},
    Config, Subnet,
};
use ipc_provider::manager::NeedsConfirmation;
use serde_json::{json, Value};
use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tempfile::TempDir;

#[test]
fn test_amount() {
    let amount = f64_to_token_amount(1000000.1f64).unwrap();
    assert_eq!(amount, TokenAmount::from_nano(1000000100000000u128));
}

#[derive(Debug, Parser)]
struct FeeCommand {
    #[command(flatten)]
    fee: FeeArgs,
}

#[test]
fn fee_rate_is_a_whole_number_of_sat_per_vb_and_yes_confirms_in_the_first_request() {
    let parse = |args: &[&str]| FeeCommand::try_parse_from([&["x"], args].concat());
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

const PARENT: &str = "/b4";
const BITCOIN_ADDRESS: &str = "bcrt1q3fznspr3e02artm9df7tk827a2xhny2m4zzr6n";
const EVM_ADDRESS: &str = "0x1111111111111111111111111111111111111111";
/// The EVM address of the secret key 1, whose x-only key is `VALIDATOR_KEY`.
const VALIDATOR_EVM_ADDRESS: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
const VALIDATOR_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

type Requests = Arc<Mutex<Vec<Value>>>;
type Reply = Arc<dyn Fn(&Value) -> Value + Send + Sync>;

struct TestCli {
    directory: TempDir,
    subnet: String,
    requests: Requests,
    server: tokio::task::JoinHandle<()>,
}

impl TestCli {
    fn new(reply: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Self {
        async fn rpc(
            State((requests, reply)): State<(Requests, Reply)>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            requests.lock().unwrap().push(request.clone());
            let mut response = reply(&request);
            response["jsonrpc"] = json!("2.0");
            response["id"] = request["id"].clone();
            Json(response)
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Requests::default();
        let app = Router::new()
            .route("/", post(rpc))
            .route("/api", post(rpc))
            .with_state((requests.clone(), Arc::new(reply) as Reply));
        let server = axum::Server::from_tcp(listener).unwrap();
        let server =
            tokio::spawn(async move { server.serve(app.into_make_service()).await.unwrap() });

        let directory = tempfile::tempdir().unwrap();
        let id = SubnetID::new_btc(4, &"11".repeat(20)).unwrap();
        let subnet = id.to_string();
        let mut config = Config::new();
        config.keystore_path = Some(directory.path().join("wallet").to_str().unwrap().into());
        config.add_subnet(Subnet {
            id: PARENT.parse().unwrap(),
            config: SubnetConfig::Btc(BTCSubnet {
                provider_http: url.parse().unwrap(),
                provider_timeout: Some(Duration::from_secs(3)),
                auth_token: None,
            }),
        });
        config.add_subnet(Subnet {
            id,
            config: SubnetConfig::Fevm(EVMSubnet {
                provider_http: url.parse().unwrap(),
                provider_timeout: Some(Duration::from_secs(3)),
                auth_token: None,
                registry_addr: ethers_address_to_fil_address(&EVM_ADDRESS.parse().unwrap())
                    .unwrap(),
                gateway_addr: ethers_address_to_fil_address(&EVM_ADDRESS.parse().unwrap()).unwrap(),
            }),
        });
        std::fs::create_dir(directory.path().join("wallet")).unwrap();
        std::fs::write(
            directory.path().join("config.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();
        Self {
            directory,
            subnet,
            requests,
            server,
        }
    }

    fn command(&self, arguments: &[&str]) -> Command {
        // Unit tests use the executable built by cargo build --bin ipc-cli.
        let executable = std::env::var_os("CARGO_BIN_EXE_ipc-cli")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join(format!("ipc-cli{}", std::env::consts::EXE_SUFFIX))
            });
        assert!(
            executable.is_file(),
            "build ipc-cli before running these tests: {}",
            executable.display()
        );
        let mut command = Command::new(executable);
        command
            .current_dir(self.directory.path())
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .env_remove("NETWORK")
            .args(["--network", "mainnet", "--config-path", "config.toml"])
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    async fn run(&self, arguments: &[&str]) -> Output {
        let command = self.command(arguments);
        tokio::task::spawn_blocking(move || run_command(command))
            .await
            .unwrap()
    }

    async fn import_validator_key(&self) {
        let private_key = format!("{:064x}", 1);
        success(
            self.run(&[
                "wallet",
                "import",
                "--wallet-type",
                "evm",
                "--private-key",
                &private_key,
            ])
            .await,
        );
    }
}

fn run_command(mut command: Command) -> Output {
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!("ipc-cli timed out: {command:?}, {output:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

impl Drop for TestCli {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn result(value: Value) -> Value {
    json!({"result": value})
}

fn error(code: i64, message: &str, data: Value) -> Value {
    json!({"error": {"code": code, "message": message, "data": data}})
}

fn provider_error() -> Value {
    error(-32000, "transaction refused", json!("provider test"))
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn failure(output: Output, expected: &str) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("main process failed: "), "{stdout}");
    assert!(stdout.contains(expected), "{stdout}");
    assert!(!stdout.contains("transaction submitted"));
    stdout
}

fn assert_line(stdout: &str, expected: &str) {
    assert!(stdout.lines().any(|line| line == expected), "{stdout}");
}

fn assert_info(stdout: &str, expected: &str) {
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("INFO") && line.trim_end().ends_with(expected)),
        "{stdout}"
    );
}

fn create_arguments() -> Vec<&'static str> {
    vec![
        "subnet",
        "create",
        "--parent",
        PARENT,
        "--min-validators",
        "1",
        "--bottomup-check-period",
        "10",
        "btc",
        "--min-validator-stake",
        "1000",
        "--power-unit-exponent",
        "2",
        "--validator-whitelist",
        VALIDATOR_KEY,
        "--epoch-length",
        "100",
        "--min-timeout",
        "1",
        "--max-timeout",
        "4",
        "--min-deposit",
        "546",
        "--kill-vote-period",
        "2",
        "--kill-delay-period",
        "2",
    ]
}

fn join_ue_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "subnet",
        "join-ue",
        "--subnet",
        subnet,
        "--from",
        VALIDATOR_EVM_ADDRESS,
        "--collateral",
        "2000",
        "--ip",
        "127.0.0.1:26656",
        "--backup-address",
        BITCOIN_ADDRESS,
        "--epochs",
        "2",
    ]
}

fn join_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "subnet",
        "join",
        "--subnet",
        subnet,
        "--from",
        VALIDATOR_EVM_ADDRESS,
        "btc",
        "--collateral",
        "2000",
        "--ip",
        "127.0.0.1:26656",
        "--backup-address",
        BITCOIN_ADDRESS,
    ]
}

fn fund_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "cross-msg",
        "fund",
        "--subnet",
        subnet,
        "btc",
        "--to",
        EVM_ADDRESS,
        "2000",
    ]
}

fn exit_arguments(subnet: &str) -> Vec<&str> {
    vec!["subnet", "unstake-ue", "--subnet", subnet]
}

fn transaction_reply(request: &Value) -> Value {
    let txid = "23".repeat(32);
    result(match request["method"].as_str().unwrap() {
        "createsubnet" => {
            json!({"subnet_id": SubnetID::new_btc(4, &"33".repeat(20)).unwrap().to_string()})
        }
        "joinsubnet" => json!({"join_txid": txid}),
        "fundsubnet" => json!({"fund_txid": txid}),
        "unstakeue" => json!({"txid": txid, "amount": 2000, "address": BITCOIN_ADDRESS}),
        "getconfirmedcount" => json!(172),
        method => panic!("unexpected provider method {method}"),
    })
}

#[tokio::test]
async fn create_logs_the_subnet_id_on_success() {
    let cli = TestCli::new(transaction_reply);
    let id = SubnetID::new_btc(4, &"33".repeat(20)).unwrap();
    assert_info(
        &success(cli.run(&create_arguments()).await),
        &format!("created subnet with id: {id}"),
    );
}

#[tokio::test]
async fn join_and_fund_print_the_last_processed_bitcoin_height() {
    let cli = TestCli::new(transaction_reply);
    cli.import_validator_key().await;
    for (arguments, expected) in [
        (
            join_arguments(&cli.subnet),
            "join transaction submitted at height: 172",
        ),
        (
            join_ue_arguments(&cli.subnet),
            "join-ue transaction submitted at height: 172",
        ),
        (
            fund_arguments(&cli.subnet),
            "fund transaction submitted at height: 172",
        ),
    ] {
        assert_line(&success(cli.run(&arguments).await), expected);
    }
}

#[tokio::test]
async fn exit_prints_its_txid_collateral_and_backup_address() {
    let cli = TestCli::new(transaction_reply);
    let txid = "23".repeat(32);
    let expected = format!("unstake-ue transaction submitted: txid {txid}; 2000 sats of collateral spent, paid minus the fee to {BITCOIN_ADDRESS}");
    assert_line(
        &success(cli.run(&exit_arguments(&cli.subnet)).await),
        &expected,
    );
}

#[tokio::test]
async fn refused_transactions_print_the_provider_error_and_exit_with_one() {
    let cli = TestCli::new(|_| provider_error());
    cli.import_validator_key().await;
    for (arguments, method) in [
        (create_arguments(), "createsubnet"),
        (join_arguments(&cli.subnet), "joinsubnet"),
        (join_ue_arguments(&cli.subnet), "joinsubnet"),
        (fund_arguments(&cli.subnet), "fundsubnet"),
        (exit_arguments(&cli.subnet), "unstakeue"),
    ] {
        cli.requests.lock().unwrap().clear();
        let stderr = failure(
            cli.run(&arguments).await,
            "JSON-RPC error: code=-32000, message=transaction refused, details=",
        );
        assert!(stderr.contains("provider test"), "{stderr}");
        let requests = cli.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["method"], method);
    }
}

#[tokio::test]
async fn a_transaction_retries_a_monitor_behind_error_after_one_second() {
    let times = Arc::new(Mutex::new(Vec::new()));
    let received_at = times.clone();
    let cli = TestCli::new(move |request| {
        if request["method"] == "fundsubnet" {
            let mut received_at = received_at.lock().unwrap();
            received_at.push(Instant::now());
            if received_at.len() == 1 {
                return error(-32004, "Bitcoin height not processed", Value::Null);
            }
        }
        transaction_reply(request)
    });
    let stdout = success(cli.run(&fund_arguments(&cli.subnet)).await);
    assert_line(&stdout, "fund transaction submitted at height: 172");
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 2);
    assert!(times[1] - times[0] >= Duration::from_secs(1));
    let requests = fund_requests(&cli);
    assert_eq!(requests[0]["params"], requests[1]["params"]);
}

fn genesis_arguments(subnet: &str) -> Vec<&str> {
    vec!["subnet", "genesis-epoch", "--subnet", subnet]
}

fn validators_arguments(subnet: &str) -> Vec<&str> {
    vec!["subnet", "list-validators", "--subnet", subnet]
}

fn checkpoint_height_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "checkpoint",
        "last-bottomup-checkpoint-height",
        "--subnet",
        subnet,
    ]
}

fn top_down_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "cross-msg",
        "list-topdown-msgs",
        "--subnet",
        subnet,
        "--from",
        "171",
        "--to",
        "171",
    ]
}

fn validator_changes_arguments(subnet: &str) -> Vec<&str> {
    vec![
        "checkpoint",
        "list-validator-changes",
        "--subnet",
        subnet,
        "--from-epoch",
        "171",
        "--to-epoch",
        "171",
    ]
}

#[tokio::test]
async fn genesis_epoch_prints_the_bootstrap_bitcoin_height() {
    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "getgenesisinfo");
        result(json!({"genesis_block_height": 141, "bootstrapped": true}))
    });
    let stdout = success(cli.run(&genesis_arguments(&cli.subnet)).await);
    assert_line(&stdout, "genesis epoch: 141");
}

#[tokio::test]
async fn genesis_epoch_reports_a_subnet_that_has_not_bootstrapped() {
    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "getgenesisinfo");
        result(json!({"genesis_block_height": null, "bootstrapped": false}))
    });
    failure(
        cli.run(&genesis_arguments(&cli.subnet)).await,
        "Invalid bootstrap_block_height",
    );
}

#[tokio::test]
async fn last_checkpoint_height_prints_the_subnet_height_or_zero() {
    for (recorded, expected) in [
        (Value::Null, "height: 0"),
        (
            json!({"checkpoint_height": 27, "block_height": 172}),
            "height: 27",
        ),
    ] {
        let cli = TestCli::new(move |request| {
            assert_eq!(request["method"], "getsubnetcheckpoint");
            result(recorded.clone())
        });
        assert_line(
            &success(cli.run(&checkpoint_height_arguments(&cli.subnet)).await),
            expected,
        );
    }
}

#[tokio::test]
#[ignore = "a member of the current configuration is also printed as a validator that the current configuration does not seat yet"]
async fn list_validators_prints_current_then_waiting_validators_and_collateral_in_btc() {
    let waiting_address = "0x2222222222222222222222222222222222222222";
    let cli = TestCli::new(move |request| {
        assert_eq!(request["method"], "getsubnet");
        let validator = |address, collateral| {
            json!({
                "pubkey": VALIDATOR_KEY, "subnet_address": address, "collateral": collateral,
                "power": 1, "backup_address": BITCOIN_ADDRESS, "ip": "127.0.0.1:26656",
                "join_txid": "23".repeat(32),
            })
        };
        result(json!({
            "committee": {"configuration_number": 0, "threshold": 1,
                "multisig_address": BITCOIN_ADDRESS, "validators": [validator(EVM_ADDRESS, 1_000_000)]},
            "waiting_committee": {"configuration_number": 1, "threshold": 2,
                "multisig_address": BITCOIN_ADDRESS,
                "validators": [validator(EVM_ADDRESS, 1_000_000), validator(waiting_address, 2_000_000)]},
        }))
    });
    let stdout = success(cli.run(&validators_arguments(&cli.subnet)).await);
    let active = ethers_address_to_fil_address(&EVM_ADDRESS.parse().unwrap()).unwrap();
    let waiting = ethers_address_to_fil_address(&waiting_address.parse().unwrap()).unwrap();
    let active = format!("{active}: ValidatorInfo(staking: ValidatorStaking(confirmed_collateral: 0.01, total_collateral: 0.01, metadata: 0x), is_active: true, is_waiting: false)");
    let waiting = format!("{waiting}: ValidatorInfo(staking: ValidatorStaking(confirmed_collateral: 0, total_collateral: 0.02, metadata: 0x), is_active: false, is_waiting: true)");
    let validators: Vec<_> = stdout
        .lines()
        .filter(|line| line.contains("ValidatorInfo("))
        .collect();
    assert_eq!(validators, [active, waiting]);
}

#[tokio::test]
async fn listing_validators_before_bootstrap_reports_the_subnet_as_missing() {
    let cli = TestCli::new(|request| {
        let subnet_id = request["params"]["subnet_id"].as_str().unwrap_or_default();
        match request["method"].as_str().unwrap() {
            "getsubnet" => error(
                -32602,
                &format!("Subnet {subnet_id} not found."),
                Value::Null,
            ),
            "getgenesisinfo" => {
                result(json!({"genesis_block_height": null, "bootstrapped": false}))
            }
            method => panic!("unexpected provider method {method}"),
        }
    });
    failure(
        cli.run(&validators_arguments(&cli.subnet)).await,
        &format!("Subnet {} not found.", cli.subnet),
    );
}

#[tokio::test]
async fn top_down_messages_print_the_bitcoin_height_hash_and_message_value_and_nonce() {
    let hash = "ab".repeat(32);
    let cli = TestCli::new(|request| {
        result(match request["method"].as_str().unwrap() {
            "getblockhash" => json!("ab".repeat(32)),
            "getrootnetmessages" => json!([{
                "kind": "fund",
                "msg": {"subnet_id": request["params"]["subnet_id"], "address": EVM_ADDRESS, "amount": 1000},
                "block_hash": "ab".repeat(32), "block_height": 171, "nonce": 7, "txid": "23".repeat(32),
            }]),
            method => panic!("unexpected provider method {method}"),
        })
    });
    let stdout = success(cli.run(&top_down_arguments(&cli.subnet)).await);
    let lines: Vec<_> = stdout.lines().collect();
    let expected = format!("block height: 171, block hash: {hash}, number of messages: 1");
    let header = lines
        .iter()
        .position(|line| line.replace("0x", "") == expected)
        .unwrap_or_else(|| panic!("{stdout}"));
    let message = lines[header + 1];
    assert!(message.starts_with("from: "), "{message}");
    assert!(message.contains(", to: "), "{message}");
    assert!(message.contains(", message: "), "{message}");
    assert!(
        message
            .trim_end()
            .ends_with(", value: 10000000000000, nonce: 7"),
        "{message}"
    );
}

#[tokio::test]
async fn validator_changes_logs_the_changes_at_the_requested_bitcoin_height() {
    let cli = TestCli::new(|request| {
        result(match request["method"].as_str().unwrap() {
            "getblockhash" => json!("ab".repeat(32)),
            "getstakechanges" => json!([]),
            method => panic!("unexpected provider method {method}"),
        })
    });
    let stdout = success(cli.run(&validator_changes_arguments(&cli.subnet)).await);
    assert_info(&stdout, "changes at height: 171 are: []");
}

#[tokio::test]
async fn refused_monitor_queries_print_the_error_and_exit_with_one() {
    let cli = TestCli::new(|_| provider_error());
    for arguments in [
        genesis_arguments(&cli.subnet),
        validators_arguments(&cli.subnet),
        checkpoint_height_arguments(&cli.subnet),
        top_down_arguments(&cli.subnet),
        validator_changes_arguments(&cli.subnet),
    ] {
        failure(cli.run(&arguments).await, "transaction refused");
    }
}

#[tokio::test]
async fn a_missing_subnet_error_names_the_requested_subnet_and_known_subnets() {
    let cli = TestCli::new(|_| panic!("missing subnet must be refused before a provider request"));
    let missing = "/b1";
    let mut arguments = create_arguments();
    arguments[3] = missing;
    let stderr = failure(
        cli.run(&arguments).await,
        &format!("subnet not found: {missing}"),
    );
    assert!(stderr.contains("known subnets: ["), "{stderr}");
    assert!(stderr.contains(&cli.subnet), "{stderr}");
    assert!(cli.requests.lock().unwrap().is_empty());
}

fn import_arguments<'a>(subnet: &'a str, wallet_type: &'a str) -> Vec<&'a str> {
    let mut args = vec![
        "wallet",
        "import",
        "--subnet",
        subnet,
        "--wallet-type",
        wallet_type,
        "--path",
        "key",
    ];
    if wallet_type == "eots" {
        args.extend(["--nonce-seed-path", "seed"]);
    }
    args
}

#[tokio::test]
async fn key_imports_send_absolute_paths_to_the_provider_and_succeed() {
    let cli = TestCli::new(|request| {
        result(match request["method"].as_str().unwrap() {
            "importvalidatorkey" => json!({"pubkey": VALIDATOR_KEY}),
            "importeotskey" => json!({"pk_eots": VALIDATOR_KEY}),
            method => panic!("unexpected provider method {method}"),
        })
    });
    std::fs::write(cli.directory.path().join("key"), "01".repeat(32)).unwrap();
    std::fs::write(cli.directory.path().join("seed"), "02".repeat(32)).unwrap();
    for (wallet_type, method) in [("btc", "importvalidatorkey"), ("eots", "importeotskey")] {
        cli.requests.lock().unwrap().clear();
        success(cli.run(&import_arguments(&cli.subnet, wallet_type)).await);
        let requests = cli.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["method"], method);
        let params = &requests[0]["params"];
        assert_eq!(params["subnet_id"], cli.subnet);
        assert_eq!(params["path"], json!(cli.directory.path().join("key")));
        if wallet_type == "eots" {
            assert_eq!(
                params["nonce_seed_path"],
                json!(cli.directory.path().join("seed"))
            );
        }
    }
}

#[tokio::test]
async fn refused_key_imports_print_the_error_and_exit_with_one() {
    let cli = TestCli::new(|_| error(-32000, "key import refused", Value::Null));
    std::fs::write(cli.directory.path().join("key"), "01".repeat(32)).unwrap();
    std::fs::write(cli.directory.path().join("seed"), "02".repeat(32)).unwrap();
    for wallet_type in ["btc", "eots"] {
        failure(
            cli.run(&import_arguments(&cli.subnet, wallet_type)).await,
            "key import refused",
        );
    }
}

const QUESTION: &str = "Send anyway? [y/N]";

fn confirmation_reply(request: &Value) -> Value {
    if request["method"] == "getconfirmedcount" || request["params"]["confirm"] == true {
        transaction_reply(request)
    } else {
        let reason = match request["method"].as_str().unwrap() {
            "joinsubnet" => "join near the cutoff",
            "fundsubnet" => "high fee",
            method => panic!("unexpected provider method {method}"),
        };
        error(
            -32006,
            reason,
            json!({"fee": 5050, "fee_rate": 101, "conditions": [reason]}),
        )
    }
}

fn fund_requests(cli: &TestCli) -> Vec<Value> {
    cli.requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request["method"] == "fundsubnet")
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_confirmation_refusal_without_a_terminal_exits_with_the_error() {
    let cli = TestCli::new(confirmation_reply);
    let stderr = failure(cli.run(&fund_arguments(&cli.subnet)).await, "high fee");
    assert!(!stderr.contains(QUESTION), "{stderr}");
    let requests = fund_requests(&cli);
    assert_eq!(requests.len(), 1);
    assert_ne!(requests[0]["params"]["confirm"], true);
}

#[tokio::test]
async fn yes_confirms_the_first_request_without_a_terminal() {
    let cli = TestCli::new(confirmation_reply);
    let mut arguments = fund_arguments(&cli.subnet);
    arguments.splice(7..7, ["--yes", "--fee-rate", "101"]);
    let stdout = success(cli.run(&arguments).await);
    assert_line(&stdout, "fund transaction submitted at height: 172");
    assert!(!stdout.contains(QUESTION), "{stdout}");
    let requests = fund_requests(&cli);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["params"]["confirm"], true);
    assert_eq!(requests[0]["params"]["fee_rate"], 101);
}

#[cfg(target_os = "linux")]
async fn run_on_terminal(cli: &TestCli, arguments: &[&str], input: &[u8]) -> Output {
    use std::{ffi::c_void, fs::File, io::Write, os::fd::FromRawFd, ptr};

    #[link(name = "util")]
    extern "C" {
        fn openpty(
            master: *mut i32,
            slave: *mut i32,
            name: *mut i8,
            term: *const c_void,
            size: *const c_void,
        ) -> i32;
    }

    let (mut master, mut slave) = (-1, -1);
    // openpty returns two new file descriptors on success.
    let result = unsafe {
        openpty(
            &mut master,
            &mut slave,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    let mut master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    master.write_all(input).unwrap();
    let mut command = cli.command(arguments);
    command.stdin(slave);
    tokio::task::spawn_blocking(move || {
        let output = run_command(command);
        drop(master);
        output
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn terminal_approval_follows_the_error_and_retries_with_the_fee_rate_given() {
    let cli = TestCli::new(confirmation_reply);
    cli.import_validator_key().await;
    for (args, reason, method, expected) in [
        (
            fund_arguments(&cli.subnet),
            "high fee",
            "fundsubnet",
            "fund transaction submitted at height: 172",
        ),
        (
            join_ue_arguments(&cli.subnet),
            "join near the cutoff",
            "joinsubnet",
            "join-ue transaction submitted at height: 172",
        ),
    ] {
        cli.requests.lock().unwrap().clear();
        let output = run_on_terminal(&cli, &args, b"y\n").await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.find(reason).unwrap() < stdout.find(QUESTION).unwrap(),
            "{stdout}"
        );
        assert_line(&stdout, expected);
        let requests = cli.requests.lock().unwrap();
        let attempts: Vec<_> = requests
            .iter()
            .filter(|request| request["method"] == method)
            .collect();
        assert_eq!(attempts.len(), 2);
        let mut expected = attempts[0]["params"].clone();
        assert_ne!(expected["confirm"], true);
        expected["confirm"] = json!(true);
        expected["fee_rate"] = json!(101);
        assert_eq!(attempts[1]["params"], expected);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn terminal_decline_or_eof_ends_with_the_error_without_a_second_request() {
    let cli = TestCli::new(confirmation_reply);
    for input in [b"n\n".as_slice(), b"\x04".as_slice()] {
        cli.requests.lock().unwrap().clear();
        let output = run_on_terminal(&cli, &fund_arguments(&cli.subnet), input).await;
        let stderr = failure(output, "high fee");
        assert!(
            stderr.find("high fee").unwrap() < stderr.find(QUESTION).unwrap(),
            "{stderr}"
        );
        assert_eq!(fund_requests(&cli).len(), 1);
    }
}

fn evm_calldata(request: &Value) -> &str {
    let transaction = &request["params"][0];
    transaction["data"]
        .as_str()
        .or_else(|| transaction["input"].as_str())
        .unwrap()
}

fn evm_result(tokens: &[ethers::abi::Token]) -> Value {
    result(json!(format!(
        "0x{}",
        hex::encode(ethers::abi::encode(tokens))
    )))
}

fn evm_selector(signature: &str) -> String {
    format!("0x{}", hex::encode(ethers::utils::id(signature)))
}

#[tokio::test]
async fn parent_finality_prints_the_committed_bitcoin_height() {
    use ethers::abi::Token;

    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "eth_call");
        assert_eq!(
            evm_calldata(request),
            evm_selector("getLatestParentFinality()")
        );
        evm_result(&[Token::Tuple(vec![
            Token::Uint(171.into()),
            Token::FixedBytes(vec![0xab; 32]),
        ])])
    });
    let args = ["cross-msg", "parent-finality", "--subnet", &cli.subnet];
    let stdout = success(cli.run(&args).await);
    assert!(
        stdout
            .lines()
            .any(|line| line.split_whitespace().last() == Some("171")),
        "{stdout}"
    );
}

#[tokio::test]
async fn token_metadata_prints_the_home_token_as_json() {
    use ethers::abi::Token;

    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "eth_call");
        let calldata = evm_calldata(request);
        if calldata.starts_with(&evm_selector("getWrappedToken((uint64,address[]),address)")) {
            return evm_result(&[Token::Address(Default::default())]);
        }
        assert!(calldata.starts_with(&evm_selector(
            "getTokenMetadata((uint64,address[]),address)"
        )));
        evm_result(&[Token::Tuple(vec![
            Token::String("Subnet token".into()),
            Token::String("SBT".into()),
            Token::Uint(8.into()),
        ])])
    });
    let args = [
        "cross-msg",
        "query-token-metadata",
        "--subnet",
        &cli.subnet,
        "--home-subnet",
        &cli.subnet,
        "--home-token",
        EVM_ADDRESS,
    ];
    let stdout = success(cli.run(&args).await);
    let metadata: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(
        metadata,
        json!({"name":"Subnet token","symbol":"SBT","decimals":8,"wrapped_token":null})
    );
}

#[tokio::test]
async fn checkpoint_signature_bundles_print_the_subnet_height_and_json_on_the_next_line() {
    use ethers::abi::Token;

    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "eth_call");
        let calldata = evm_calldata(request);
        let tokens = if calldata.starts_with(&evm_selector("getCheckpointSignatureBundle(uint256)"))
        {
            vec![
                Token::Tuple(vec![
                    Token::Tuple(vec![
                        Token::Uint(4.into()),
                        Token::Array(vec![Token::Address(EVM_ADDRESS.parse().unwrap())]),
                    ]),
                    Token::Uint(27.into()),
                    Token::FixedBytes(vec![0xab; 32]),
                    Token::Uint(0.into()),
                    Token::Uint(0.into()),
                    Token::Array(vec![]),
                    Token::Tuple(vec![Token::Tuple(vec![
                        Token::Tuple(vec![Token::Uint(0.into()), Token::Uint(0.into())]),
                        Token::FixedBytes(vec![0; 32]),
                    ])]),
                ]),
                Token::Tuple(vec![
                    Token::FixedBytes(vec![0xab; 32]),
                    Token::FixedBytes(vec![1; 32]),
                    Token::Uint(1.into()),
                    Token::Uint(1.into()),
                    Token::Bool(true),
                ]),
                Token::Array(vec![Token::Address(EVM_ADDRESS.parse().unwrap())]),
                Token::Array(vec![Token::Bytes(vec![1; 65])]),
            ]
        } else {
            assert!(calldata.starts_with(&evm_selector("getBitcoinCheckpointSignatures(uint256)")));
            vec![
                Token::Bytes(vec![]),
                Token::Bytes(vec![]),
                Token::Array(vec![]),
                Token::Array(vec![]),
            ]
        };
        evm_result(&tokens)
    });
    let args = [
        "checkpoint",
        "list-bottomup-bundle",
        "--subnet",
        &cli.subnet,
        "--from-epoch",
        "27",
        "--to-epoch",
        "27",
    ];
    let stdout = success(cli.run(&args).await);
    let mut lines = stdout.lines();
    assert!(
        lines.any(|line| line == "bottom up checkpoint bundle at height: 27"),
        "{stdout}"
    );
    let bundle: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(bundle["checkpoint"]["block_height"], 27);
    assert_eq!(bundle["signatories"].as_array().unwrap().len(), 1);
    assert_eq!(bundle["signatures"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn quorum_reached_events_print_the_subnet_height_checkpoint_hash_and_weight() {
    use ethers::abi::Token;

    let cli = TestCli::new(|request| {
        assert_eq!(request["method"], "eth_getLogs");
        let data = ethers::abi::encode(&[
            Token::Uint(0.into()),
            Token::Uint(27.into()),
            Token::FixedBytes(vec![0xab; 32]),
            Token::Uint(7.into()),
        ]);
        result(json!([{
            "address": EVM_ADDRESS,
            "topics": [format!("0x{}", hex::encode(ethers::utils::keccak256("QuorumReached(uint8,uint256,bytes32,uint256)")))],
            "data": format!("0x{}", hex::encode(data)),
            "blockNumber": "0x1b",
            "blockHash": format!("0x{}", "10".repeat(32)),
            "transactionHash": format!("0x{}", "11".repeat(32)),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false,
        }]))
    });
    let args = [
        "checkpoint",
        "quorum-reached-events",
        "--subnet",
        &cli.subnet,
        "--from-epoch",
        "27",
        "--to-epoch",
        "27",
    ];
    let stdout = success(cli.run(&args).await).replace("0x", "");
    let expected = format!(
        "QuorumReachedEvent<height: 27, checkpoint: {}, quorum_weight: ",
        "ab".repeat(32)
    );
    assert!(
        stdout.lines().any(|line| line
            .strip_prefix(&expected)
            .and_then(|weight| weight.strip_suffix('>'))
            .is_some_and(|weight| !weight.is_empty())),
        "{stdout}"
    );
}

#[tokio::test]
async fn wallet_balances_prints_keys_and_amounts_or_reports_a_failed_lookup() {
    for (wallet_type, expected) in [
        ("evm", Some("200000000000")),
        ("btc", Some("20")),
        ("evm", None),
    ] {
        let cli = TestCli::new(move |request| {
            assert_eq!(request["method"], "eth_getBalance");
            if expected.is_some() {
                result(json!(format!("0x{:x}", 200_000_000_000u64)))
            } else {
                provider_error()
            }
        });
        let private_key = "01".repeat(32);
        success(
            cli.run(&[
                "wallet",
                "import",
                "--wallet-type",
                "evm",
                "--private-key",
                &private_key,
            ])
            .await,
        );
        let args = [
            "wallet",
            "balances",
            "--subnet",
            &cli.subnet,
            "--wallet-type",
            wallet_type,
        ];
        let output = cli.run(&args).await;
        if let Some(expected) = expected {
            let stdout = success(output);
            let requests = cli.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            let address = requests[0]["params"][0].as_str().unwrap();
            let account = ethers_address_to_fil_address(&address.parse().unwrap()).unwrap();
            assert!(
                stdout.lines().any(|line| {
                    let Some((printed, balance)) = line.split_once(" - Balance: ") else {
                        return false;
                    };
                    (printed.eq_ignore_ascii_case(address)
                        || printed.get(1..) == account.to_string().get(1..))
                        && balance == expected
                }),
                "{stdout}"
            );
        } else {
            failure(output, "Error fetching balances");
        }
    }
}

#[tokio::test]
async fn refused_subnet_queries_print_the_error_and_exit_with_one() {
    let cli = TestCli::new(|_| provider_error());
    for args in [
        vec!["cross-msg", "parent-finality", "--subnet", &cli.subnet],
        vec![
            "cross-msg",
            "query-token-metadata",
            "--subnet",
            &cli.subnet,
            "--home-subnet",
            &cli.subnet,
            "--home-token",
            EVM_ADDRESS,
        ],
        vec![
            "checkpoint",
            "list-bottomup-bundle",
            "--subnet",
            &cli.subnet,
            "--from-epoch",
            "27",
            "--to-epoch",
            "27",
        ],
        vec![
            "checkpoint",
            "quorum-reached-events",
            "--subnet",
            &cli.subnet,
            "--from-epoch",
            "27",
            "--to-epoch",
            "27",
        ],
    ] {
        failure(cli.run(&args).await, "transaction refused");
    }
}
