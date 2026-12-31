use super::*;
use fendermint_vm_genesis::{Power, Validator};
use quickcheck_macros::quickcheck;

use crate::fvm::checkpoint::{
    checkpoint_heights_above, into_power_map, newly_final_heights, outputs_to_presign, power_diff,
    previous_checkpoint_height, resign_plan, should_post_fee_estimate,
    should_post_slash_pre_signature,
};

use super::{checkpoint::GetSlashOutputReturn, getter, PowerTable, PowerUpdates};
use crate::{
    fvm::{
        bundle::{bundle_path, contracts_path, custom_actors_bundle_path},
        state::FvmStateParams,
        store::memory::MemoryBlockstore,
        upgrades::UpgradeScheduler,
        FvmMessageInterpreter,
    },
    genesis::create_test_genesis_state,
    ExecInterpreter,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ethers::abi::{AbiDecode, Token};
use fendermint_vm_core::Timestamp;
use fendermint_vm_genesis::{
    ipc::{GatewayParams, IpcParams},
    Account, Actor, ActorMeta, Collateral, Genesis, PermissionMode, SignerAddr,
};
use fendermint_vm_message::{
    chain::ChainMessage,
    query::{ActorState, FvmQuery, GasEstimate},
};
use fvm_ipld_encoding::{from_slice, to_vec, BytesDe, BytesSer, RawBytes};
use fvm_shared::{
    clock::ChainEpoch, econ::TokenAmount, error::ExitCode, message::Message,
    version::NetworkVersion,
};
use ipc_api::subnet_id::SubnetID;
use ipc_provider::config::{
    subnet::{BTCSubnet, SubnetConfig},
    Subnet,
};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
};
use tendermint_rpc::endpoint::{abci_query, broadcast, status};

mod conversion {
    pub(super) use super::super::{checkpoint, checkpoint_data};
    pub(super) use fvm_shared::address::Address;
    pub(super) use ipc_api::address::IPCAddress;
    pub(super) use ipc_api::cross::{IpcEnvelope, IpcMsgKind};
    pub(super) use ipc_api::subnet_id::SubnetID;

    pub(super) fn child() -> SubnetID {
        SubnetID::new(4, vec![Address::new_delegated(10, &[0u8; 20]).unwrap()])
    }

    pub(super) fn evm() -> Address {
        Address::new_delegated(10, &[7u8; 20]).unwrap()
    }

    pub(super) fn transfer(subnet: &SubnetID, to: &Address, nonce: u64) -> IpcEnvelope {
        IpcEnvelope {
            kind: IpcMsgKind::Transfer,
            to: IPCAddress::new(subnet, to).unwrap(),
            value: ipc_api::token_amount_from_satoshi(1000u64),
            from: IPCAddress::new(&child(), &evm()).unwrap(),
            message: vec![],
            nonce,
        }
    }

    pub(super) fn checkpoint_with(
        msgs: Vec<checkpoint::IpcEnvelope>,
    ) -> checkpoint::BottomUpCheckpoint {
        checkpoint::BottomUpCheckpoint {
            subnet_id: checkpoint::SubnetID::try_from(&child()).unwrap(),
            block_height: 30.into(),
            block_hash: [9; 32],
            next_configuration_number: 7,
            slash_pre_signature_count: 3,
            msgs,
            ..Default::default()
        }
    }

    pub(super) fn assert_header_kept(data: &ipc_api::checkpoint::BottomUpCheckpoint) {
        assert_eq!(data.block_height, 30);
        assert_eq!(data.block_hash, vec![9; 32]);
        assert_eq!(data.next_configuration_number, 7);
        assert_eq!(data.slash_pre_signature_count, 3);
    }
}

#[test]
fn checkpoint_data_leave_out_messages_that_cannot_be_converted() {
    use conversion::*;

    type Spoil = fn(&mut checkpoint::IpcEnvelope);
    let cases: [(&str, Spoil); 4] = [
        ("unknown kind", |m| m.kind = u8::MAX),
        ("invalid sender address type", |m| {
            m.from.raw_address.addr_type = u8::MAX
        }),
        ("invalid recipient address type", |m| {
            m.to.raw_address.addr_type = u8::MAX
        }),
        ("malformed recipient address", |m| {
            m.to.raw_address = checkpoint::FvmAddress {
                addr_type: 4,
                payload: vec![1, 2, 3].into(),
            }
        }),
    ];
    let root = SubnetID::new_root(4);
    let btc = ipc_api::address::fvm_address_from_bitcoin_address("bcrt1qexample").unwrap();
    let originals = [
        transfer(&root, &btc, 0),
        transfer(&root, &btc, 1),
        transfer(&child(), &evm(), 2),
        transfer(&child(), &evm(), 3),
    ];
    for (case, spoil) in cases {
        let msgs = originals
            .iter()
            .map(|m| {
                let mut msg = checkpoint::IpcEnvelope::try_from(m.clone()).unwrap();
                if m.nonce % 2 == 1 {
                    spoil(&mut msg);
                }
                msg
            })
            .collect();
        let result = checkpoint_data(&checkpoint_with(msgs));
        assert!(result.is_ok(), "{case}: {result:?}");
        let data = result.unwrap();
        let nonces: Vec<u64> = data.msgs.iter().map(|m| m.nonce).collect();
        assert_eq!(nonces, vec![0, 2], "{case}");
        for (msg, expected) in data.msgs.iter().zip([&originals[0], &originals[2]]) {
            assert_eq!(msg.from, expected.from, "{case}");
            assert_eq!(msg.to, expected.to, "{case}");
            assert_eq!(msg.value, expected.value, "{case}");
            assert_eq!(msg.message, expected.message, "{case}");
        }
        assert_header_kept(&data);
    }
}

#[test]
fn checkpoint_data_keep_the_header_of_a_checkpoint_whose_messages_all_cannot_be_converted() {
    use conversion::*;

    let mut bad = checkpoint::IpcEnvelope::try_from(transfer(&child(), &evm(), 0)).unwrap();
    bad.kind = u8::MAX;
    let data = checkpoint_data(&checkpoint_with(vec![bad])).unwrap();
    assert!(data.msgs.is_empty());
    assert_header_kept(&data);
}

fn checkpoint_at(height: u64) -> getter::BottomUpCheckpoint {
    getter::BottomUpCheckpoint {
        block_height: height.into(),
        ..Default::default()
    }
}

fn heights(plan: &[super::CheckpointToSign]) -> Vec<(u64, bool, bool)> {
    plan.iter()
        .map(|c| {
            (
                c.checkpoint.block_height.as_u64(),
                c.checkpoint_signature,
                c.bitcoin_signature,
            )
        })
        .collect()
}

#[test]
fn resigning_a_missing_bitcoin_signature_while_the_checkpoint_signature_is_in_the_gateway() {
    let plan = resign_plan(vec![], 301, vec![checkpoint_at(200)]);
    assert_eq!(heights(&plan), vec![(200, false, true)]);
    let plan = resign_plan(vec![checkpoint_at(100)], 301, vec![checkpoint_at(100)]);
    assert_eq!(heights(&plan), vec![(100, true, true)]);
    let plan = resign_plan(vec![checkpoint_at(100)], 301, vec![]);
    assert_eq!(heights(&plan), vec![(100, true, false)]);
}

#[test]
fn no_signature_for_a_checkpoint_already_submitted_or_not_final() {
    assert!(resign_plan(vec![], 301, vec![]).is_empty());
    let plan = resign_plan(vec![checkpoint_at(300), checkpoint_at(200)], 300, vec![]);
    assert_eq!(heights(&plan), vec![(200, true, false)]);
    let plan = resign_plan(vec![checkpoint_at(300)], 301, vec![]);
    assert_eq!(heights(&plan), vec![(300, true, false)]);
}

fn unslashable(txid: &str, keys: &[[u8; 32]], signer: bool) -> ipc_api::eots::UnslashableOutput {
    ipc_api::eots::UnslashableOutput {
        txid: txid.to_string(),
        vout: 1,
        keys: keys.iter().map(|k| (*k, 1)).collect(),
        threshold: 2,
        signer,
    }
}

#[test]
fn slash_pre_signatures_of_the_outputs_naming_this_validator() {
    let (a, own) = ([1u8; 32], [2u8; 32]);
    let outputs = vec![
        unslashable("t1", &[a, own], true),
        unslashable("t2", &[own, a], true),
        unslashable("t3", &[a], false),
    ];
    let to_sign: Vec<_> = outputs_to_presign(&own, outputs)
        .into_iter()
        .map(|o| o.txid)
        .collect();
    assert_eq!(to_sign, vec!["t1".to_string(), "t2".to_string()]);
}

#[test]
fn slash_pre_signature_posted_once() {
    let output = |carried: u64, posted: bool| GetSlashOutputReturn {
        carried_height: carried.into(),
        posted,
    };
    // not posted, whether or not a checkpoint carried the output
    assert!(should_post_slash_pre_signature(&output(0, false)));
    assert!(should_post_slash_pre_signature(&output(350, false)));
    // already posted
    assert!(!should_post_slash_pre_signature(&output(0, true)));
    assert!(!should_post_slash_pre_signature(&output(350, true)));
}

fn power_update(current: PowerTable, updates: PowerUpdates) -> PowerTable {
    let mut current = into_power_map(current);

    for v in updates.0 {
        let k = v.public_key.0.serialize();
        if v.power.0 == 0 {
            current.remove(&k);
        } else {
            current.insert(k, v);
        }
    }

    PowerTable(current.into_values().collect())
}

#[derive(Debug, Clone)]
struct TestPowerTables {
    current: PowerTable,
    next: PowerTable,
}

impl quickcheck::Arbitrary for TestPowerTables {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        let v = 1 + usize::arbitrary(g) % 10;
        let c = 1 + usize::arbitrary(g) % v;
        let n = 1 + usize::arbitrary(g) % v;

        let vs = (0..v).map(|_| Validator::arbitrary(g)).collect::<Vec<_>>();
        let cvs = vs.iter().take(c).cloned().collect();
        let nvs = vs
            .into_iter()
            .skip(v - n)
            .map(|mut v| {
                v.power = Power::arbitrary(g);
                v
            })
            .collect();

        TestPowerTables {
            current: PowerTable(cvs),
            next: PowerTable(nvs),
        }
    }
}

#[quickcheck]
fn prop_power_diff_update(powers: TestPowerTables) {
    let diff = power_diff(powers.current.clone(), powers.next.clone());
    let next = power_update(powers.current, diff);

    // Order shouldn't matter.
    let next = into_power_map(next);
    let expected = into_power_map(powers.next);

    assert_eq!(next, expected)
}

#[quickcheck]
fn prop_power_diff_nochange(v1: Validator<Power>, v2: Validator<Power>) {
    let current = PowerTable(vec![v1.clone(), v2.clone()]);
    let next = PowerTable(vec![v2, v1]);
    assert!(power_diff(current, next).0.is_empty());
}

#[test]
fn first_signing_when_next_height_final() {
    assert!(!newly_final_heights(99, 100).contains(&100));
    assert!(newly_final_heights(100, 101).contains(&100));
    assert_eq!(newly_final_heights(101, 350), 101..350);
    assert!(newly_final_heights(0, 1).is_empty());
    assert_eq!(newly_final_heights(0, 201), 1..201);
}

#[quickcheck]
fn prop_first_signing_once(steps: Vec<u8>) {
    let mut prev = 0;
    let mut seen = Vec::new();
    for step in steps {
        let next = prev + u64::from(step);
        seen.extend(newly_final_heights(prev, next));
        prev = next;
    }
    let expected: Vec<u64> = (1..prev).collect();
    assert_eq!(seen, expected);
}

/// Checkpoints at 10, 20 and 30, period 10.
#[test]
fn the_previous_checkpoint_is_the_highest_checkpoint_below_from_the_multiple_of_the_period() {
    let previous =
        |height| previous_checkpoint_height(height, 10, |h| Ok([10, 20, 30].contains(&h))).unwrap();
    assert_eq!(previous(30), Some(20));
    assert_eq!(previous(20), Some(10));
    assert_eq!(previous(10), None);
}

#[test]
fn resigning_above_checkpointed() {
    let heights = |checkpointed, final_height| {
        checkpoint_heights_above(checkpointed, final_height, 100).collect::<Vec<_>>()
    };
    assert_eq!(heights(0, 301), vec![100, 200, 300]);
    assert_eq!(heights(100, 301), vec![200, 300]);
    assert_eq!(heights(150, 301), vec![200, 300]);
    assert!(heights(300, 301).is_empty());
    assert_eq!(heights(100, 300), vec![200]);
}

/// `(last recorded checkpoint height, checkpoint height, period)` and the heights of the
/// earlier checkpoints that Fendermint sends.
#[test]
fn checkpoint_heights_above_the_last_recorded_and_below_the_checkpoint_are_in_subnet_height_order()
{
    for (recorded, height, period, expected) in [
        (0, 10, 10, vec![]),
        (0, 40, 10, vec![10, 20, 30]),
        (10, 40, 10, vec![20, 30]),
        (20, 40, 10, vec![30]),
        (30, 40, 10, vec![]),
        (14, 35, 7, vec![21, 28]),
    ] {
        assert_eq!(
            checkpoint_heights_above(recorded, height, period).collect::<Vec<_>>(),
            expected
        );
    }
}

/// Period 10 and period 5.
#[test]
fn the_fee_estimate_is_posted_in_subnet_block_h_minus_5_of_each_checkpoint_height_h() {
    let posted = |period| {
        (1..=40)
            .filter(|h| should_post_fee_estimate(*h, period))
            .collect::<Vec<_>>()
    };
    assert_eq!(posted(10), vec![5, 15, 25, 35]);
    assert_eq!(posted(5), vec![5, 10, 15, 20, 25, 30, 35, 40]);
}

#[test]
fn the_checkpoint_signature_carries_no_fee_estimate_and_the_fee_estimate_is_posted_alone() {
    use crate::fvm::state::ipc::GatewayCaller;
    use ethers::abi::AbiDecode;
    use fendermint_crypto::SecretKey;
    use fendermint_vm_genesis::ValidatorKey;

    let gateway = GatewayCaller::<fvm_ipld_blockstore::MemoryBlockstore>::default();
    let secret_key = SecretKey::try_from(vec![1u8; 32]).unwrap();
    let validator = Validator {
        public_key: ValidatorKey::new(secret_key.public_key()),
        power: Power(1),
    };
    let calldata = gateway
        .add_checkpoint_signature_calldata(
            super::checkpoint::BottomUpCheckpoint::default(),
            &[validator.clone()],
            &validator,
            &secret_key,
        )
        .unwrap();
    super::checkpoint::AddCheckpointSignatureCall::decode(&calldata).unwrap();

    let calldata = gateway.add_fee_estimate_calldata(7).unwrap();
    let call = super::checkpoint::AddFeeEstimateCall::decode(&calldata).unwrap();
    assert_eq!(call.fee_estimate, 7);
}

/// `(rate, recorded at)` of a checkpoint, the subnet final height and the rate to sign at.
#[test]
fn bitcoin_signatures_wait_until_the_subnet_block_that_records_the_fee_rate_is_final() {
    for (rate, recorded_at, final_height, expected) in [
        (0, 0, 100, None),
        (0, 0, u64::MAX, None),
        (7, 101, 100, None),
        (7, 100, 100, Some(7)),
        (7, 30, 100, Some(7)),
        (u32::MAX, 100, 100, Some(u32::MAX)),
    ] {
        assert_eq!(
            super::fee_rate_to_sign(rate, recorded_at, final_height),
            expected,
            "rate {rate} recorded at {recorded_at}, final height {final_height}"
        );
    }
}

type Calls = checkpoint::CheckpointingFacetCalls;

fn checkpoint_with_subnet_at(height: u64) -> getter::BottomUpCheckpoint {
    getter::BottomUpCheckpoint {
        block_height: height.into(),
        block_hash: [height as u8; 32],
        subnet_id: getter::SubnetID {
            root: 4,
            route: vec![ethers::types::Address::repeat_byte(1)],
        },
        ..Default::default()
    }
}

#[derive(Clone)]
struct SubnetClient {
    key: PublicKey,
    committed: Arc<AtomicBool>,
    commit_requested: Arc<tokio::sync::Notify>,
    catching_up: bool,
    posted: Arc<tokio::sync::Notify>,
    checkpoints: Arc<BTreeMap<u64, getter::BottomUpCheckpoint>>,
    posts: Arc<Mutex<Vec<Calls>>>,
}

impl SubnetClient {
    fn new() -> Self {
        let key = SecretKey::try_from(vec![1; 32]).unwrap().public_key();
        Self {
            key,
            committed: Arc::new(AtomicBool::new(true)),
            commit_requested: Default::default(),
            catching_up: false,
            posted: Default::default(),
            checkpoints: Arc::new(
                [10, 20, 30]
                    .into_iter()
                    .map(|h| (h, checkpoint_with_subnet_at(h)))
                    .collect(),
            ),
            posts: Default::default(),
        }
    }

    fn context(&self) -> ValidatorContext<Self> {
        let key = SecretKey::try_from(vec![1; 32]).unwrap();
        let addr = Address::new_secp256k1(&key.public_key().serialize()).unwrap();
        let broadcaster = Broadcaster::new(
            self.clone(),
            addr,
            key.clone(),
            TokenAmount::from_atto(1),
            TokenAmount::from_atto(0),
            1.0,
        )
        .with_max_retries(0)
        .with_retry_delay(Duration::from_millis(1));
        ValidatorContext::new(key, addr, broadcaster)
    }

    fn call_result(&self, data: &[u8]) -> Vec<u8> {
        if let Ok(call) = getter::BottomUpCheckpointCall::decode(data) {
            let height = call.e.as_u64();
            return ethers::abi::encode(&[self
                .checkpoints
                .get(&height)
                .cloned()
                .unwrap_or_default()
                .into_token()]);
        }
        let call = Calls::decode(data).expect("gateway query");
        match call {
            Calls::GetSlashPreSignatures(_) => ethers::abi::encode(&[Token::Array(vec![])]),
            Calls::GetBitcoinCheckpointSignatures(call) => {
                assert!(self.checkpoints.contains_key(&call.height.as_u64()));
                ethers::abi::encode(&[
                    Token::Bytes(vec![call.height.as_u32() as u8]),
                    Token::Bytes(vec![]),
                    Token::Array(vec![Token::Address(ethers::types::Address::repeat_byte(1))]),
                    Token::Array(vec![Token::Bytes(vec![call.height.as_u32() as u8; 64])]),
                ])
            }
            other => panic!("unexpected gateway query: {other:?}"),
        }
    }
}

fn protobuf_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut result = vec![0x12];
    let mut len = bytes.len();
    while len >= 128 {
        result.push((len as u8 & 127) | 128);
        len >>= 7;
    }
    result.push(len as u8);
    result.extend_from_slice(bytes);
    result
}

#[async_trait]
impl Client for SubnetClient {
    async fn perform<R>(&self, request: R) -> Result<R::Output, tendermint_rpc::Error>
    where
        R: tendermint_rpc::SimpleRequest,
    {
        use tendermint_rpc::Response;
        // fendermint_rpc sends its ABCI queries through `perform`.
        let request: Value = serde_json::from_str(&request.into_json()).unwrap();
        assert_eq!(
            request["method"], "abci_query",
            "unexpected Tendermint request"
        );
        let params = &request["params"];
        let query = self
            .abci_query(
                params["path"].as_str().map(String::from),
                hex::decode(params["data"].as_str().unwrap()).unwrap(),
                params["height"]
                    .as_str()
                    .map(|h| Height::try_from(h.parse::<u64>().unwrap()).unwrap()),
                false,
            )
            .await?;
        let response =
            json!({"jsonrpc": "2.0", "id": request["id"], "result": {"response": query}});
        Ok(R::Response::from_string(response.to_string())?.into())
    }

    async fn commit<H>(&self, height: H) -> Result<commit::Response, tendermint_rpc::Error>
    where
        H: Into<Height> + Send,
    {
        let height = height.into();
        self.commit_requested.notify_one();
        while !self.committed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let hash = "01".repeat(32);
        Ok(serde_json::from_value(json!({
            "canonical": true,
            "signed_header": {
                "header": {
                    "version":{"block":"11","app":"1"}, "chain_id":"checkpoint-test", "height":height.to_string(),
                    "time":"2024-01-01T00:00:00Z", "last_block_id":null, "last_commit_hash":"",
                    "data_hash":"", "validators_hash":hash, "next_validators_hash":hash,
                    "consensus_hash":hash, "app_hash":"01", "last_results_hash":"", "evidence_hash":"",
                    "proposer_address":"01".repeat(20)
                },
                "commit":{"height":height.to_string(),"round":0,"block_id":{"hash":hash,"parts":{"total":1,"hash":hash}},"signatures":[]}
            }
        })).unwrap())
    }

    async fn latest_commit(&self) -> Result<commit::Response, tendermint_rpc::Error> {
        self.commit(40u32).await
    }

    async fn status(&self) -> Result<status::Response, tendermint_rpc::Error> {
        let validator: tendermint::PublicKey = ValidatorKey::new(self.key).try_into().unwrap();
        Ok(serde_json::from_value(json!({
            "node_info": {
                "protocol_version": {"p2p":"8","block":"11","app":"1"},
                "id": "01".repeat(20), "listen_addr": "tcp://127.0.0.1:26656",
                "network": "checkpoint-test", "version": "0.37.0",
                "channels": "40202122233038606100", "moniker":"validator",
                "other": {"tx_index":"on","rpc_address":"tcp://127.0.0.1:26657"}
            },
            "sync_info": {
                "latest_block_hash": "01".repeat(32), "latest_app_hash": "01",
                "latest_block_height":"40", "latest_block_time":"2024-01-01T00:00:00Z",
                "catching_up":self.catching_up
            },
            "validator_info": {
                "address":tendermint::account::Id::from(validator),
                "pub_key":validator, "voting_power":"7", "proposer_priority":"0"
            }
        }))
        .unwrap())
    }

    async fn validators<H>(
        &self,
        height: H,
        _: Paging,
    ) -> Result<validators::Response, tendermint_rpc::Error>
    where
        H: Into<Height> + Send,
    {
        let validator: tendermint::PublicKey = ValidatorKey::new(self.key).try_into().unwrap();
        Ok(serde_json::from_value(json!({
            "block_height":height.into().to_string(),
            "validators":[{"address":tendermint::account::Id::from(validator),"pub_key":validator,"voting_power":"7","proposer_priority":"0"}],
            "count":"1","total":"1"
        })).unwrap())
    }

    async fn abci_query<V>(
        &self,
        path: Option<String>,
        data: V,
        height: Option<Height>,
        _: bool,
    ) -> Result<abci_query::AbciQuery, tendermint_rpc::Error>
    where
        V: Into<Vec<u8>> + Send,
    {
        let mut key = Vec::new();
        let value = if path.as_deref() == Some(PARENT_FINALITY_QUERY_PATH) {
            (499 + height.expect("state after the checkpoint").value())
                .to_be_bytes()
                .to_vec()
        } else {
            match from_slice::<FvmQuery>(&data.into()).expect("FVM query") {
                FvmQuery::ActorState(_) => {
                    let actor = ActorState {
                        code: cid::Cid::default(),
                        state: cid::Cid::default(),
                        sequence: 0,
                        balance: TokenAmount::from_atto(1_000_000_000u64),
                        delegated_address: None,
                    };
                    key = to_vec(&100u64).unwrap();
                    to_vec(&actor).unwrap()
                }
                FvmQuery::EstimateGas(_) => to_vec(&GasEstimate {
                    exit_code: ExitCode::OK,
                    info: String::new(),
                    return_data: RawBytes::default(),
                    gas_limit: 10_000_000,
                })
                .unwrap(),
                FvmQuery::Call(message) => {
                    let calldata: BytesDe = from_slice(message.params.bytes()).unwrap();
                    let abi = self.call_result(&calldata.0);
                    to_vec(&protobuf_bytes(&to_vec(&BytesSer(&abi)).unwrap())).unwrap()
                }
                other => panic!("unexpected FVM query: {other:?}"),
            }
        };
        Ok(abci_query::AbciQuery {
            key,
            value,
            height: height.unwrap_or_else(|| Height::from(40u32)),
            ..Default::default()
        })
    }

    async fn broadcast_tx_sync<T>(
        &self,
        tx: T,
    ) -> Result<broadcast::tx_sync::Response, tendermint_rpc::Error>
    where
        T: Into<Vec<u8>> + Send,
    {
        let ChainMessage::Signed(tx) = from_slice(&tx.into()).unwrap() else {
            panic!("signed transaction")
        };
        let calldata: BytesDe = from_slice(tx.message.params.bytes()).unwrap();
        self.posts
            .lock()
            .unwrap()
            .push(Calls::decode(&calldata.0).unwrap());
        self.posted.notify_one();
        Ok(serde_json::from_str(
            &json!({"code":0,"data":"","log":"","hash":"01".repeat(32)}).to_string(),
        )
        .unwrap())
    }
}

struct Provider {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Provider {
    fn new(mut response: impl FnMut(&Value) -> Value + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let worker = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                let mut stream = incoming.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut byte = [0];
                while !bytes.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                }
                let header = String::from_utf8(bytes).unwrap();
                let len: usize = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap();
                let mut body = vec![0; len];
                stream.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                recorded.lock().unwrap().push(request.clone());
                let mut reply = response(&request);
                reply["jsonrpc"] = json!("2.0");
                reply["id"] = request["id"].clone();
                let body = reply.to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        Self {
            url,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn manager(&self) -> ipc_provider::manager::BtcSubnetManager {
        let subnet = Subnet {
            id: "/b4".parse().unwrap(),
            config: SubnetConfig::Btc(BTCSubnet {
                provider_http: self.url.parse().unwrap(),
                provider_timeout: Some(Duration::from_secs(2)),
                auth_token: None,
            }),
        };
        ipc_provider::manager::BtcSubnetManager::new(&subnet).unwrap()
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
        let joined = self.worker.take().unwrap().join();
        if !thread::panicking() {
            joined.unwrap();
        }
    }
}

fn checkpoint_to_sign(height: u64, previous_height: Option<u64>) -> CheckpointToSign {
    CheckpointToSign {
        checkpoint: checkpoint_with_subnet_at(height),
        checkpoint_signature: false,
        bitcoin_signature: true,
        previous_height,
        fee_rate: 42,
    }
}

fn provider_reply(request: &Value) -> Value {
    match request["method"].as_str().unwrap() {
        "getsubnetcheckpoint" => json!({"result":{"checkpoint_height":20}}),
        "getfeeestimate" => json!({"result":42}),
        "getunslashableoutputs" => json!({"result":[]}),
        "gencheckpointpsbt" => json!({"result":{
            "unsigned_psbt_base64":STANDARD.encode([1, 2, 3]),
            "psbt_inputs_signatures":["01".repeat(64)], "batch_transfer_tx_hex":null
        }}),
        method => panic!("unexpected provider method: {method}"),
    }
}

fn subnet_id() -> SubnetID {
    SubnetID::new_btc(4, &"01".repeat(32)).unwrap()
}

fn exec_interpreter(
    client: &SubnetClient,
    provider: &Provider,
) -> FvmMessageInterpreter<MemoryBlockstore, SubnetClient> {
    FvmMessageInterpreter::new_for_bitcoin_parent(
        client.clone(),
        Some(client.context()),
        1.0,
        1.0,
        false,
        UpgradeScheduler::new(),
        subnet_id(),
        provider.manager(),
    )
    .with_push_chain_meta(false)
}

async fn subnet_state(client: &SubnetClient) -> (MemoryBlockstore, FvmStateParams) {
    let owner = Address::from(EthAddress::from(client.key));
    let genesis = Genesis {
        chain_name: "checkpoint-test".into(),
        chain_id: Some(4),
        timestamp: Timestamp(1_700_000_000),
        network_version: NetworkVersion::V21,
        base_fee: TokenAmount::from_atto(100),
        power_scale: 0,
        validators: vec![Validator {
            public_key: ValidatorKey::new(client.key),
            power: Collateral(TokenAmount::from_whole(7)),
        }],
        accounts: vec![Actor {
            meta: ActorMeta::Account(Account {
                owner: SignerAddr(owner),
            }),
            balance: TokenAmount::from_whole(100),
        }],
        eam_permission_mode: PermissionMode::Unrestricted,
        ipc: Some(IpcParams {
            gateway: GatewayParams {
                subnet_id: subnet_id(),
                bottom_up_check_period: 10,
                ..GatewayParams::default()
            },
            reward: None,
            ipc_btc_emission_subnet: SubnetID::new_btc(4, &"02".repeat(32)).unwrap(),
        }),
    };
    let (state, output) = create_test_genesis_state(
        bundle_path(),
        custom_actors_bundle_path(),
        contracts_path(),
        genesis,
    )
    .await
    .unwrap();
    let (state_root, store) = state.finalize().unwrap();
    (
        store,
        FvmStateParams {
            state_root,
            timestamp: output.timestamp,
            network_version: output.network_version,
            base_fee: output.base_fee,
            circ_supply: output.circ_supply,
            chain_id: output.chain_id.into(),
            power_scale: output.power_scale,
            app_version: 0,
            consensus_params: None,
            reward_state: None,
        },
    )
}

fn executing_at(
    store: &MemoryBlockstore,
    params: &FvmStateParams,
    client: &SubnetClient,
    height: ChainEpoch,
) -> FvmExecState<MemoryBlockstore> {
    FvmExecState::new(
        store.clone(),
        &fvm::engine::MultiEngine::new(1),
        height,
        params.clone(),
    )
    .unwrap()
    .with_block_producer(client.key)
    .with_block_hash([height as u8; 32])
}

fn create_checkpoint_in_state(state: &mut FvmExecState<MemoryBlockstore>, height: u64) {
    let gateway = GatewayCaller::default();
    let mut checkpoint = convert_checkpoint(checkpoint_with_subnet_at(height)).unwrap();
    checkpoint.subnet_id =
        checkpoint::SubnetID::from_token(gateway.subnet_id(state).unwrap().into_token()).unwrap();
    let (_, validators) = gateway.current_power_table(state).unwrap();
    let result = gateway
        .create_bottom_up_checkpoint(state, checkpoint, &validators, Default::default())
        .unwrap();
    assert!(result.apply_ret.msg_receipt.exit_code.is_success());
}

fn post_gateway_call(
    gateway: &GatewayCaller<MemoryBlockstore>,
    state: &mut FvmExecState<MemoryBlockstore>,
    client: &SubnetClient,
    calldata: ethers::types::Bytes,
) {
    let (result, _) = state
        .execute_implicit_ok(Message {
            version: 0,
            from: EthAddress::from(client.key).into(),
            to: gateway.addr().into(),
            sequence: 0,
            value: TokenAmount::from_atto(0),
            method_num: fendermint_vm_actor_interface::ipc::gateway::METHOD_INVOKE_CONTRACT,
            params: RawBytes::serialize(BytesSer(&calldata)).unwrap(),
            gas_limit: 10_000_000_000,
            gas_fee_cap: TokenAmount::from_atto(0),
            gas_premium: TokenAmount::from_atto(0),
        })
        .unwrap();
    assert!(result.msg_receipt.exit_code.is_success());
}

#[tokio::test]
async fn the_first_resigning_after_synchronization_checks_earlier_checkpoints() {
    let client = SubnetClient::new();
    let (store, mut params) = subnet_state(&client).await;
    for height in [10, 20, 30, 40] {
        let mut state = executing_at(&store, &params, &client, height);
        create_checkpoint_in_state(&mut state, height as u64);
        params.state_root = state.commit().unwrap().0;
    }

    let gateway = GatewayCaller::default();
    let mut state = executing_at(&store, &params, &client, 40);
    let signing_heights = |state: &mut FvmExecState<MemoryBlockstore>| {
        checkpoints_to_resign(&gateway, state, client.key, 40, Some(10), 10)
            .unwrap()
            .into_iter()
            .filter(|checkpoint| checkpoint.bitcoin_signature)
            .map(|checkpoint| checkpoint.checkpoint.block_height.as_u64())
            .collect::<Vec<_>>()
    };
    assert_eq!(signing_heights(&mut state), [20, 30]);

    let checkpoint = gateway
        .bottom_up_checkpoint(&mut state, 20)
        .unwrap()
        .unwrap();
    let calldata = gateway
        .add_bitcoin_checkpoint_signature_calldata(
            &convert_checkpoint(checkpoint).unwrap(),
            ipc_api::checkpoint::BitcoinCheckpointSignature {
                unsigned_psbt: ipc_api::checkpoint::UnsignedPsbt::encode(&[20]).unwrap(),
                signature: vec![20; 64],
                transfer_tx: ipc_api::checkpoint::BitcoinTx::encode(&[]).unwrap(),
            },
        )
        .unwrap();
    post_gateway_call(&gateway, &mut state, &client, calldata);
    assert_eq!(signing_heights(&mut state), [30]);
}

#[tokio::test]
async fn execution_posts_an_estimate_only_at_h_minus_five() {
    let client = SubnetClient::new();
    let provider = Provider::new(provider_reply);
    let (store, params) = subnet_state(&client).await;
    let interpreter = exec_interpreter(&client, &provider);
    for (height, posts_estimate) in [
        (4, false),
        (5, true),
        (6, false),
        (14, false),
        (15, true),
        (16, false),
    ] {
        client.posts.lock().unwrap().clear();
        let state = executing_at(&store, &params, &client, height);
        interpreter.end(state).await.unwrap();
        let posted = tokio::time::timeout(
            Duration::from_millis(if posts_estimate { 2000 } else { 100 }),
            client.posted.notified(),
        )
        .await;
        assert_eq!(posted.is_ok(), posts_estimate, "subnet height {height}");
        let posts = client.posts.lock().unwrap();
        if posts_estimate {
            assert!(
                matches!(posts.as_slice(), [Calls::AddFeeEstimate(call)] if call.fee_estimate == 42)
            );
        } else {
            assert!(posts.is_empty(), "subnet height {height}: {posts:?}");
        }
    }
    assert_eq!(
        provider
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request["method"] == "getfeeestimate")
            .count(),
        2
    );
}

#[tokio::test]
async fn a_synchronizing_node_posts_no_fee_estimate_at_h_minus_five() {
    let client = SubnetClient {
        catching_up: true,
        ..SubnetClient::new()
    };
    let provider = Provider::new(provider_reply);
    let (store, params) = subnet_state(&client).await;
    let state = executing_at(&store, &params, &client, 5);
    exec_interpreter(&client, &provider)
        .end(state)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), client.posted.notified())
            .await
            .is_err()
    );
    assert!(client.posts.lock().unwrap().is_empty());
    assert!(provider
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request["method"] != "getfeeestimate"));
}

async fn broadcast(
    client: &SubnetClient,
    provider: &Provider,
    checkpoints: Vec<CheckpointToSign>,
    post_estimate: bool,
) -> anyhow::Result<()> {
    broadcast_signatures(
        client,
        &client.context(),
        &GatewayCaller::<MemoryBlockstore>::default(),
        ChainID::from(4),
        checkpoints,
        40,
        Some(ipc_api::subnet_id::SubnetID::new_btc(4, &"01".repeat(32)).unwrap()),
        Some(provider.manager()),
        10,
        post_estimate,
    )
    .await
}

#[tokio::test]
async fn an_estimate_is_broadcast_without_waiting_for_a_checkpoint_signature() {
    let provider = Provider::new(provider_reply);
    let client = SubnetClient::new();
    broadcast(&client, &provider, vec![], true).await.unwrap();
    assert_eq!(
        provider
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r["method"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["getfeeestimate"]
    );
    assert!(
        matches!(client.posts.lock().unwrap().as_slice(), [Calls::AddFeeEstimate(call)] if call.fee_estimate == 42)
    );
}

#[tokio::test]
async fn a_validator_without_an_estimate_posts_none() {
    let provider =
        Provider::new(|_| json!({"error":{"code":-32603,"message":"no fee estimate","data":null}}));
    let client = SubnetClient::new();
    let _ = broadcast(&client, &provider, vec![], true).await;
    assert_eq!(provider.requests.lock().unwrap().len(), 1);
    assert!(client.posts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_bitcoin_signature_does_not_stop_the_next_checkpoint() {
    let provider = Provider::new(|request| {
        if request["method"] == "gencheckpointpsbt"
            && request["params"]["checkpoint_hash"] == "14".repeat(32)
        {
            return json!({"error":{"code":-32603,"message":"validator key unavailable","data":null}});
        }
        provider_reply(request)
    });
    let client = SubnetClient::new();
    let _ = broadcast(
        &client,
        &provider,
        vec![
            checkpoint_to_sign(20, Some(10)),
            checkpoint_to_sign(30, Some(20)),
        ],
        false,
    )
    .await;
    let requests = provider.requests.lock().unwrap();
    let attempts: Vec<_> = requests
        .iter()
        .filter(|r| r["method"] == "gencheckpointpsbt")
        .map(|r| r["params"]["checkpoint_hash"].as_str().unwrap())
        .collect();
    assert_eq!(attempts, ["14".repeat(32), "1e".repeat(32)]);
    assert!(matches!(client.posts.lock().unwrap().as_slice(),
        [Calls::AddBitcoinCheckpointSignature(call)] if call.height.as_u64() == 30));
}

#[tokio::test]
async fn every_earlier_checkpoint_above_the_last_recorded_is_sent_in_height_order() {
    let client = SubnetClient::new();
    for (recorded, expected) in [(0, vec![10, 20]), (10, vec![20]), (20, vec![])] {
        let provider = Provider::new(move |request| {
            if request["method"] == "getsubnetcheckpoint" {
                assert_eq!(request["params"]["max_block_height"], 530);
                let result = if recorded == 0 {
                    Value::Null
                } else {
                    json!({"checkpoint_height":recorded})
                };
                return json!({"result": result});
            }
            provider_reply(request)
        });
        broadcast(
            &client,
            &provider,
            vec![checkpoint_to_sign(30, Some(20))],
            false,
        )
        .await
        .unwrap();
        let requests = provider.requests.lock().unwrap();
        let signing = requests
            .iter()
            .find(|r| r["method"] == "gencheckpointpsbt")
            .unwrap();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|height: u8| {
                json!({
                    "checkpoint_height": height,
                    "unsigned_psbt_base64": STANDARD.encode([height]),
                    "signatures": [[hex::encode([height; 64])]]
                })
            })
            .collect();
        assert_eq!(signing["params"]["earlier_checkpoints"], json!(expected));
    }
}

#[tokio::test]
async fn signing_uses_the_parent_finality_of_the_previous_checkpoint() {
    let provider = Provider::new(provider_reply);
    let client = SubnetClient::new();
    let previous =
        previous_checkpoint_height(30, 10, |h| Ok(client.checkpoints.contains_key(&h))).unwrap();
    broadcast(
        &client,
        &provider,
        vec![checkpoint_to_sign(30, previous)],
        false,
    )
    .await
    .unwrap();
    let requests = provider.requests.lock().unwrap();
    let signing = requests
        .iter()
        .find(|r| r["method"] == "gencheckpointpsbt")
        .unwrap();
    assert_eq!(signing["params"]["parent_finality_height"], 530);
    assert_eq!(signing["params"]["previous_parent_finality_height"], 520);
}

#[tokio::test]
async fn fresh_rates_request_bitcoin_signatures_on_the_first_signing() {
    let provider = Provider::new(|request| {
        if request["method"] == "getsubnetcheckpoint" {
            json!({"result": null})
        } else {
            provider_reply(request)
        }
    });
    let client = SubnetClient {
        checkpoints: Arc::new(BTreeMap::from([
            (10, checkpoint_with_subnet_at(10)),
            (20, checkpoint_with_subnet_at(20)),
        ])),
        ..SubnetClient::new()
    };
    let gateway = GatewayCaller::default();
    let (store, mut params) = subnet_state(&client).await;
    let mut state = executing_at(&store, &params, &client, 19);
    let estimate = gateway.add_fee_estimate_calldata(42).unwrap();
    post_gateway_call(&gateway, &mut state, &client, estimate);
    params.state_root = state.commit().unwrap().0;

    let mut state = executing_at(&store, &params, &client, 20);
    create_checkpoint_in_state(&mut state, 20);
    assert_eq!(
        gateway.checkpoint_fee_rate(&mut state, 20).unwrap(),
        (42, 20)
    );
    assert!(newly_final_checkpoints(&gateway, &mut state, 19, 20)
        .unwrap()
        .is_empty());
    let mut first_signing = newly_final_checkpoints(&gateway, &mut state, 20, 21).unwrap();
    set_previous_heights_and_fee_rates(&gateway, &mut state, 10, 21, &mut first_signing);
    broadcast_signatures(
        &client,
        &client.context(),
        &gateway,
        ChainID::from(4),
        first_signing,
        21,
        Some(subnet_id()),
        Some(provider.manager()),
        10,
        false,
    )
    .await
    .unwrap();
    let requests = provider.requests.lock().unwrap();
    let signing: Vec<_> = requests
        .iter()
        .filter(|r| r["method"] == "gencheckpointpsbt")
        .collect();
    assert_eq!(signing.len(), 1);
    assert_eq!(signing[0]["params"]["fee_rate"], 42);
    let posts = client.posts.lock().unwrap();
    assert!(posts.iter().any(
        |call| matches!(call, Calls::AddCheckpointSignature(call) if call.height.as_u64() == 20)
    ));
    assert!(posts.iter().any(|call| matches!(call, Calls::AddBitcoinCheckpointSignature(call) if call.height.as_u64() == 20)));
    assert!(!requests.iter().any(|r| r["method"] == "getfeeestimate"));
}

#[tokio::test]
async fn an_unavailable_estimate_does_not_suppress_bitcoin_signatures_at_a_recorded_rate() {
    let provider = Provider::new(|request| {
        if request["method"] == "getfeeestimate" {
            json!({"error":{"code":-32603,"message":"no fee estimate","data":null}})
        } else {
            provider_reply(request)
        }
    });
    let client = SubnetClient::new();
    let _ = broadcast(
        &client,
        &provider,
        vec![checkpoint_to_sign(30, Some(20))],
        true,
    )
    .await;
    assert!(client.posts.lock().unwrap().iter().any(|call| matches!(call, Calls::AddBitcoinCheckpointSignature(call) if call.height.as_u64() == 30)));
}

#[tokio::test]
async fn bitcoin_signatures_wait_for_the_executed_subnet_block_to_commit() {
    let provider = Provider::new(provider_reply);
    let client = SubnetClient::new();
    client.committed.store(false, Ordering::SeqCst);
    let task_client = client.clone();
    let manager = provider.manager();
    let task = tokio::spawn(async move {
        broadcast_signatures(
            &task_client,
            &task_client.context(),
            &GatewayCaller::<MemoryBlockstore>::default(),
            ChainID::from(4),
            vec![checkpoint_to_sign(30, Some(20))],
            40,
            Some(ipc_api::subnet_id::SubnetID::new_btc(4, &"01".repeat(32)).unwrap()),
            Some(manager),
            10,
            false,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), client.commit_requested.notified())
        .await
        .unwrap();
    assert!(provider.requests.lock().unwrap().is_empty());
    assert!(client.posts.lock().unwrap().is_empty());
    client.committed.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(client
        .posts
        .lock()
        .unwrap()
        .iter()
        .any(|call| matches!(call, Calls::AddBitcoinCheckpointSignature(_))));
}
