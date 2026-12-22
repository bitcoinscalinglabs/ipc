// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Bottom up checkpoint manager

use crate::config::subnet::SubnetConfig;
use crate::config::Subnet;
use crate::manager::{BottomUpCheckpointRelayer, BtcSubnetManager, EthSubnetManager};
use crate::observe::CheckpointSubmitted;
use anyhow::{anyhow, Result};
use futures_util::future::try_join_all;
use fvm_shared::address::Address;
use fvm_shared::clock::ChainEpoch;
use ipc_api::checkpoint::BottomUpCheckpointBundle;
use ipc_api::subnet_id::NetworkType;
use ipc_observability::{emit, serde::HexEncodableBlockHash};
use ipc_wallet::{EthKeyAddress, PersistentKeyStore};
use std::cmp::max;
use std::fmt::{Display, Formatter};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Tracks the config required for bottom up checkpoint submissions
/// parent/child subnet and checkpoint period.
pub struct CheckpointConfig {
    parent: Subnet,
    child: Subnet,
    period: ChainEpoch,
}

/// Manages the submission of bottom up checkpoint. It checks if the submitter has already
/// submitted in the `last_checkpoint_height`, if not, it will submit the checkpoint at that height.
/// Then it will submit at the next submission height for the new checkpoint.
pub struct BottomUpCheckpointManager {
    metadata: CheckpointConfig,
    parent_handler: Arc<Box<dyn BottomUpCheckpointRelayer>>,
    child_handler: Arc<Box<dyn BottomUpCheckpointRelayer>>,
    /// The number of blocks away from the chain head that is considered final
    finalization_blocks: ChainEpoch,
    submission_semaphore: Arc<Semaphore>,
    keystore: Arc<RwLock<PersistentKeyStore<EthKeyAddress>>>,
}

// impl BottomUpCheckpointManager {
//     pub async fn new(
//         parent: Subnet,
//         child: Subnet,
//         parent_handler: Arc<Box<dyn BottomUpCheckpointRelayer>>,
//         child_handler: Arc<Box<dyn BottomUpCheckpointRelayer>>,
//         max_parallelism: usize,
//     ) -> Result<Self> {
//         let period = parent_handler
//             .checkpoint_period(&child.id)
//             .await
//             .map_err(|e| anyhow!("cannot get bottom up checkpoint period: {e}"))?;
//         Ok(Self {
//             metadata: CheckpointConfig {
//                 parent,
//                 child,
//                 period,
//             },
//             parent_handler,
//             child_handler,
//             finalization_blocks: 0,
//             submission_semaphore: Arc::new(Semaphore::new(max_parallelism)),
//         })
//     }

// pub fn with_finalization_blocks(mut self, finalization_blocks: ChainEpoch) -> Self {
//     self.finalization_blocks = finalization_blocks;
//     self
// }
// }

impl BottomUpCheckpointManager {
    pub async fn new(
        parent: Subnet,
        child: Subnet,
        max_parallelism: usize,
        keystore: Arc<RwLock<PersistentKeyStore<EthKeyAddress>>>,
    ) -> Result<Self> {
        tracing::info!("parent: {:?}", parent.config);
        tracing::info!("child: {:?}", child.config);
        let parent_handler: Box<dyn BottomUpCheckpointRelayer> = match &parent.config {
            SubnetConfig::Fevm(_) => Box::new(EthSubnetManager::from_subnet_with_wallet_store(
                &parent,
                Some(keystore.clone()),
            )?),
            SubnetConfig::Btc(_) => Box::new(BtcSubnetManager::new(&parent)?),
        };

        let child_handler: Box<dyn BottomUpCheckpointRelayer> = match &child.config {
            SubnetConfig::Fevm(_) => Box::new(EthSubnetManager::from_subnet_with_wallet_store(
                &child,
                Some(keystore.clone()),
            )?),
            SubnetConfig::Btc(_) => Box::new(BtcSubnetManager::new(&child)?),
        };

        let period = parent_handler
            .checkpoint_period(&child.id)
            .await
            .map_err(|e| anyhow!("cannot get bottom up checkpoint period: {e}"))?;

        Ok(Self {
            metadata: CheckpointConfig {
                parent,
                child,
                period,
            },
            parent_handler: Arc::new(parent_handler),
            child_handler: Arc::new(child_handler),
            finalization_blocks: 0,
            submission_semaphore: Arc::new(Semaphore::new(max_parallelism)),
            keystore,
        })
    }

    pub fn with_finalization_blocks(mut self, finalization_blocks: ChainEpoch) -> Self {
        self.finalization_blocks = finalization_blocks;
        self
    }
}

impl Display for BottomUpCheckpointManager {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "bottom-up relayer, parent: {:}, child: {:}",
            self.metadata.parent.id, self.metadata.child.id
        )
    }
}

impl BottomUpCheckpointManager {
    /// Getter for the parent subnet this checkpoint manager is handling
    pub fn parent_subnet(&self) -> &Subnet {
        &self.metadata.parent
    }

    /// Getter for the target subnet this checkpoint manager is handling
    pub fn child_subnet(&self) -> &Subnet {
        &self.metadata.child
    }

    /// The checkpoint period that the current manager is submitting upon
    pub fn checkpoint_period(&self) -> ChainEpoch {
        self.metadata.period
    }

    /// Run the bottom up checkpoint submission daemon in the foreground
    pub async fn run(self, submitter: Option<Address>, submission_interval: Duration) {
        tracing::info!("launching {self} for {submitter:?}");

        loop {
            if let Err(e) = self.submit_next_epoch(submitter).await {
                tracing::error!("cannot submit checkpoint due to: {e}");
            }
            tokio::time::sleep(submission_interval).await;
        }
    }

    /// Checks if the relayer has already submitted at the next submission epoch, if not it submits it.
    async fn submit_next_epoch(&self, submitter: Option<Address>) -> Result<()> {
        // The recorded checkpoints whose batch-transfer transaction is not recorded, then the
        // checkpoints above the last recorded one. Read before the last recorded height, so that a
        // checkpoint recorded between the two queries is in neither list, never in both.
        let mut heights = self
            .parent_handler
            .checkpoints_missing_batch_transfer(&self.metadata.child.id)
            .await
            .map_err(|e| {
                anyhow!("cannot obtain the checkpoints missing their batch-transfer transaction due to: {e:}")
            })?;

        let last_checkpoint_epoch = self
            .parent_handler
            .last_bottom_up_checkpoint_height(&self.metadata.child.id)
            .await
            .map_err(|e| {
                anyhow!("cannot obtain the last bottom up checkpoint height due to: {e:}")
            })?;
        tracing::info!("last submission height: {last_checkpoint_epoch}");

        // Zero before the first EOTS quorum: the genesis block, nothing to submit yet.
        let current_height = self.child_handler.finalized_epoch().await?;
        let finalized_height = max(0, current_height - self.finalization_blocks);
        tracing::info!("last submission height: {last_checkpoint_epoch}, current height: {current_height}, finalized_height: {finalized_height}");

        let start = last_checkpoint_epoch + 1;
        tracing::debug!(
            "start querying quorum reached events from : {start} to {finalized_height}"
        );

        for h in start..=finalized_height {
            let events = self.child_handler.quorum_reached_events(h).await?;
            if events.is_empty() {
                tracing::debug!("no reached events at height : {h}");
                continue;
            }

            tracing::debug!("found reached events at height : {h}");

            for event in events {
                // Note that the event will be emitted later than the checkpoint height.
                // For example, if the checkpoint height is 400 but it's actually created
                // in fendermint at height 403. This means the event.height == 400 which is
                // already committed.
                if event.height <= last_checkpoint_epoch {
                    tracing::debug!("event height already committed: {}", event.height);
                    continue;
                }
                heights.push(event.height);
            }
        }

        let mut all_submit_tasks = vec![];
        for height in heights {
            let bundle = self
                .child_handler
                .checkpoint_bundle_at(height)
                .await?
                .ok_or_else(|| anyhow!("expected checkpoint at height {height} but none found"))?;

            log::trace!("bottom up bundle: {bundle:?}");

            // We support parallel checkpoint submission using FIFO order with a limited parallelism (controlled by
            // the size of submission_semaphore).
            // We need to acquire a permit (from a limited permit pool) before submitting a checkpoint.
            // We may wait here until a permit is available.
            let parent_handler_clone = Arc::clone(&self.parent_handler);
            let submission_permit = self
                .submission_semaphore
                .clone()
                .acquire_owned()
                .await
                .unwrap();

            all_submit_tasks.push(tokio::task::spawn(async move {
                let result =
                    Self::submit_checkpoint(parent_handler_clone, submitter, bundle, height).await;

                drop(submission_permit);
                result
            }));

            tracing::debug!(
                "This round has asynchronously submitted {} checkpoints",
                all_submit_tasks.len()
            );
        }

        tracing::debug!("Waiting for all submissions to finish");
        // Return error if any of the submit task failed.
        try_join_all(all_submit_tasks).await?;

        Ok(())
    }

    async fn submit_checkpoint(
        parent_handler: Arc<Box<dyn BottomUpCheckpointRelayer>>,
        submitter: Option<Address>,
        bundle: BottomUpCheckpointBundle,
        height: ChainEpoch,
    ) -> Result<(), anyhow::Error> {
        // sanity checks and debug logs
        if bundle.checkpoint.subnet_id.parent_network_type() == Some(NetworkType::Btc) {
            if bundle.bitcoin_signatures.is_none() {
                tracing::debug!(
                    "parent subnet is bitcoin but bitcoin signatures were not found for checkpoint at height {}",
                    height
                );
            }
        } else if bundle.bitcoin_signatures.is_some() {
            tracing::debug!(
                "parent subnet is evm but bitcoin signatures were found for checkpoint at height {}",
                height
            );
        };

        let hash = bundle.checkpoint.block_hash.clone();
        let epoch = match parent_handler
            .submit_checkpoint(
                &submitter,
                bundle.checkpoint,
                bundle.signatures,
                bundle.signatories,
                bundle.bitcoin_signatures,
            )
            .await
        {
            Ok(epoch) => epoch,
            Err(e) if e.downcast_ref::<SignaturesMissing>().is_some() => {
                tracing::info!("bottom up checkpoint at height {}: {e}", height);
                return Ok(());
            }
            Err(e) => {
                let e = anyhow!(
                    "cannot submit bottom up checkpoint at height {} due to: {e}",
                    height
                );
                tracing::error!("{e}");
                return Err(e);
            }
        };

        tracing::info!(
            "submitted bottom up checkpoint({}) in parent at height {}",
            height,
            epoch
        );
        emit(CheckpointSubmitted {
            height,
            hash: HexEncodableBlockHash(hash),
        });
        Ok(())
    }
}

/// The Bitcoin signatures of a checkpoint have not reached the threshold of every input yet:
/// the relayer submits nothing and asks again at its next pass.
#[derive(Debug)]
pub struct SignaturesMissing(pub String);

impl std::fmt::Display for SignaturesMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "waiting for signatures: {}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::subnet::{BTCSubnet, EVMSubnet};
    use crate::manager::btc::tests::{
        answering_provider_mock, checkpoint_at_30, provider_mock, Requests,
    };
    use crate::observe::tests::METRIC;
    use crate::observe::BOTTOMUP_CHECKPOINT_FINALIZED_HEIGHT;
    use fvm_shared::econ::TokenAmount;
    use ipc_api::checkpoint::{
        consensus::{AggregatedStats, CompressedSummary},
        BitcoinCheckpointSignatureQuorum, BitcoinTx, BottomUpCheckpoint, CompressedActivityRollup,
        QuorumReachedEvent, Signature, UnsignedPsbt,
    };
    use ipc_api::subnet_id::SubnetID;
    use serde_json::{json, Value};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    thread_local! {
        static LOGS: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    /// Appends to the log text of this thread while `logged` captures it.
    struct ThreadLogs;

    impl std::io::Write for ThreadLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            LOGS.with(|logs| {
                if let Some(logs) = logs.borrow_mut().as_mut() {
                    logs.extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The output of `future` and the text it logged at level info and above. One subscriber
    /// serves every test: a subscriber set for one thread misses a log line that another thread
    /// reached first.
    async fn logged<T>(future: impl std::future::Future<Output = T>) -> (T, String) {
        static SUBSCRIBER: std::sync::Once = std::sync::Once::new();
        SUBSCRIBER.call_once(|| {
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::INFO)
                    .with_ansi(false)
                    .with_writer(|| ThreadLogs)
                    .finish(),
            )
            .unwrap()
        });
        LOGS.with(|logs| *logs.borrow_mut() = Some(Vec::new()));
        let output = future.await;
        let text = LOGS.with(|logs| logs.borrow_mut().take().unwrap());
        (output, String::from_utf8(text).unwrap())
    }

    /// The checkpoint at subnet height 30, with Bitcoin signatures, submitted to a provider that
    /// gives `answer`: the result and the log text.
    async fn submit(answer: Value) -> (Result<()>, String) {
        let _metric = METRIC.lock().await;
        let (manager, _) = provider_mock(0, answer);
        let bundle = BottomUpCheckpointBundle {
            checkpoint: checkpoint_at_30(0),
            signatures: vec![],
            signatories: vec![],
            bitcoin_signatures: Some(BitcoinCheckpointSignatureQuorum {
                unsigned_psbt: UnsignedPsbt(String::new()),
                signatures: vec![vec![1; 64]],
                transfer_tx: BitcoinTx(String::new()),
            }),
        };
        logged(BottomUpCheckpointManager::submit_checkpoint(
            Arc::new(Box::new(manager)),
            None,
            bundle,
            30,
        ))
        .await
    }

    /// A checkpoint that the provider submitted or found held, with or without its batch-transfer
    /// transaction: success at the provider's Bitcoin height, logged at info. An error answer of
    /// the provider: failure, logged at error with the provider's message.
    #[tokio::test]
    async fn the_relayer_logs_a_submitted_or_held_checkpoint_at_info_and_an_error_answer_at_error()
    {
        for held in [json!([]), json!(["c1"]), json!(["b1"]), json!(["c1", "b1"])] {
            let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {
                "txid": "c1", "batch_transfer_txid": "b1", "already_held": held
            }});
            let (result, logs) = submit(answer).await;
            result.unwrap();
            assert!(!logs.contains("ERROR"), "{held}: {logs}");
            let mut messages = vec![
                "checkpoint submitted on btc",
                "submitted bottom up checkpoint(30) in parent at height 7",
            ];
            if held != json!([]) {
                messages.push("already held by the Bitcoin L1 node");
            }
            for message in messages {
                let lines: Vec<&str> = logs.lines().filter(|l| l.contains(message)).collect();
                assert!(!lines.is_empty(), "{held}: {logs}");
                assert!(lines.iter().all(|l| l.contains(" INFO ")), "{held}: {logs}");
            }
        }

        for message in [
            "Bitcoin RPC failure: connection refused".to_owned(),
            "transaction rejected by mempool: mandatory-script-verify-flag-failed".to_owned(),
            format!("input spent: {}", "33".repeat(32)),
            format!("input spent: {}:0", "44".repeat(32)),
            "Error sending transaction c1 to Bitcoin network: input spent: a1:0 by transaction d1"
                .to_owned(),
        ] {
            let answer = json!({"jsonrpc": "2.0", "id": 1, "error": {
                "code": -32603,
                "message": message
            }});
            let (result, logs) = submit(answer).await;
            assert!(result.is_err(), "{message}");
            let lines: Vec<&str> = logs.lines().filter(|l| l.contains(&message)).collect();
            assert!(!lines.is_empty(), "{message}: {logs}");
            assert!(
                lines.iter().all(|l| l.contains("ERROR")),
                "{message}: {logs}"
            );
            assert!(!logs.contains("checkpoint submitted"), "{message}: {logs}");
        }
    }

    const PERIOD: ChainEpoch = 10;

    /// The Bitcoin signatures that the subnet holds for a checkpoint.
    #[derive(Clone, Copy, Debug)]
    enum Signatures {
        None,
        OneInputBelowThreshold,
        EveryInputAtThreshold,
    }

    impl Signatures {
        /// The Bitcoin signatures of the checkpoint at `height`, whose PSBT is that height.
        fn quorum(self, height: ChainEpoch) -> BitcoinCheckpointSignatureQuorum {
            let rows = match self {
                Self::None => vec![],
                Self::OneInputBelowThreshold => vec![vec![1; 128], vec![2; 128]],
                Self::EveryInputAtThreshold => vec![vec![1; 128], vec![2; 128], vec![3; 128]],
            };
            BitcoinCheckpointSignatureQuorum {
                unsigned_psbt: UnsignedPsbt(height.to_string()),
                signatures: rows,
                transfer_tx: BitcoinTx(String::new()),
            }
        }
    }

    #[derive(Default)]
    struct State {
        /// The checkpoints of the subnet, by subnet height
        checkpoints: BTreeMap<ChainEpoch, Signatures>,
        /// The subnet heights of the checkpoint bundles read
        bundle_reads: Vec<ChainEpoch>,
        /// The subnet heights of the checkpoints that the provider submitted, once per submission
        submissions: Vec<ChainEpoch>,
        /// The subnet heights of the checkpoints that the monitor recorded
        recorded: Vec<ChainEpoch>,
        /// The subnet heights of the recorded checkpoints whose batch-transfer transaction the
        /// monitor has not recorded
        missing_batch_transfer: Vec<ChainEpoch>,
        /// A checkpoint that the monitor records, without its batch-transfer transaction, right
        /// after it answers its next query
        recorded_after_query: Option<ChainEpoch>,
        /// Quorum events at a subnet height (key) for the checkpoint at an earlier subnet height
        /// (value)
        later_events: BTreeMap<ChainEpoch, ChainEpoch>,
    }

    /// A child subnet with the checkpoints of a `State`.
    struct SubnetMock(Arc<Mutex<State>>);

    #[async_trait::async_trait]
    impl BottomUpCheckpointRelayer for SubnetMock {
        async fn submit_checkpoint(
            &self,
            _: &Option<Address>,
            _: BottomUpCheckpoint,
            _: Vec<Signature>,
            _: Vec<Address>,
            _: Option<BitcoinCheckpointSignatureQuorum>,
        ) -> Result<ChainEpoch> {
            panic!("the subnet cannot submit to Bitcoin L1")
        }

        async fn last_bottom_up_checkpoint_height(&self, _: &SubnetID) -> Result<ChainEpoch> {
            Ok(0)
        }

        async fn checkpoint_period(&self, _: &SubnetID) -> Result<ChainEpoch> {
            Ok(PERIOD)
        }

        async fn checkpoint_bundle_at(
            &self,
            height: ChainEpoch,
        ) -> Result<Option<BottomUpCheckpointBundle>> {
            let mut state = self.0.lock().unwrap();
            state.bundle_reads.push(height);
            Ok(state
                .checkpoints
                .get(&height)
                .map(|signatures| bundle(height, *signatures)))
        }

        async fn quorum_reached_events(
            &self,
            height: ChainEpoch,
        ) -> Result<Vec<QuorumReachedEvent>> {
            let state = self.0.lock().unwrap();
            let own = state.checkpoints.contains_key(&height).then_some(height);
            let later = state.later_events.get(&height).copied();
            Ok(own
                .into_iter()
                .chain(later)
                .map(|height| QuorumReachedEvent {
                    obj_kind: 0,
                    height,
                    obj_hash: vec![height as u8; 32],
                    quorum_weight: TokenAmount::from_atto(1),
                })
                .collect())
        }

        async fn current_epoch(&self) -> Result<ChainEpoch> {
            let state = self.0.lock().unwrap();
            Ok(*state
                .checkpoints
                .keys()
                .chain(state.later_events.keys())
                .max()
                .unwrap())
        }
    }

    fn subnet_id() -> SubnetID {
        let mut id = SubnetID::new(4, vec![Address::new_id(123)]);
        id.root_network_type = NetworkType::Btc;
        id
    }

    fn bundle(height: ChainEpoch, signatures: Signatures) -> BottomUpCheckpointBundle {
        BottomUpCheckpointBundle {
            checkpoint: BottomUpCheckpoint {
                subnet_id: subnet_id(),
                block_height: height,
                block_hash: vec![height as u8; 32],
                next_configuration_number: 0,
                slash_pre_signature_count: 0,
                msgs: vec![],
                activity_rollup: CompressedActivityRollup {
                    consensus: CompressedSummary {
                        stats: AggregatedStats {
                            total_active_validators: 0,
                            total_num_blocks_committed: 0,
                        },
                        data_root_commitment: vec![0; 32],
                    },
                },
            },
            signatures: vec![vec![42; 65]],
            signatories: vec![Address::new_id(101)],
            bitcoin_signatures: Some(signatures.quorum(height)),
        }
    }

    /// The provider's answer: it submits a checkpoint whose signatures reach every threshold and
    /// answers a wait for signatures otherwise. The Bitcoin L1 node holds a checkpoint once
    /// submitted or recorded, and its batch-transfer transaction once submitted or recorded.
    fn provider_answer(state: &Mutex<State>, request: &Value) -> Value {
        let mut state = state.lock().unwrap();
        let method = request["method"].as_str().unwrap();
        if method != "finalizecheckpointpsbt" {
            if let Some(height) = state.recorded_after_query.take() {
                let answer = provider_answer_now(&mut state, request);
                state.recorded.push(height);
                state.missing_batch_transfer.push(height);
                return answer;
            }
        }
        provider_answer_now(&mut state, request)
    }

    fn provider_answer_now(state: &mut State, request: &Value) -> Value {
        match request["method"].as_str().unwrap() {
            "getsubnetcheckpoint" => json!({"jsonrpc": "2.0", "id": 1, "result":
                state.recorded.iter().max().map(|h| json!({"checkpoint_height": h}))
            }),
            "getcheckpointsmissingbatchtransfer" => {
                json!({"jsonrpc": "2.0", "id": 1, "result": state.missing_batch_transfer})
            }
            "finalizecheckpointpsbt" => {
                let height: ChainEpoch = request["params"]["unsigned_psbt_base64"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                match state.checkpoints[&height] {
                    Signatures::EveryInputAtThreshold => {
                        let submitted = state.submissions.contains(&height);
                        let recorded = state.recorded.contains(&height);
                        let mut already_held = vec![];
                        if submitted || recorded {
                            already_held.push("c1");
                        }
                        if submitted || recorded && !state.missing_batch_transfer.contains(&height)
                        {
                            already_held.push("b1");
                        }
                        state.submissions.push(height);
                        json!({"jsonrpc": "2.0", "id": 1, "result": {
                            "txid": "c1", "batch_transfer_txid": "b1", "already_held": already_held
                        }})
                    }
                    _ => json!({"jsonrpc": "2.0", "id": 1, "error": {
                        "code": -32005,
                        "message": "signatures missing: input 1 power 2 of 3"
                    }}),
                }
            }
            method => panic!("unexpected provider method {method}"),
        }
    }

    /// A relayer between a `SubnetMock` and a provider that answers with `provider_answer`.
    struct Relayer {
        manager: BottomUpCheckpointManager,
        state: Arc<Mutex<State>>,
        requests: Requests,
        _directory: tempfile::TempDir,
    }

    /// What one pass of the relayer left.
    struct Pass {
        submissions: Vec<ChainEpoch>,
        logs: String,
        metric: i64,
        /// The `finalizecheckpointpsbt` calls so far
        attempts: usize,
        /// The subnet heights of the `finalizecheckpointpsbt` calls of this pass, in ascending
        /// order
        heights: Vec<ChainEpoch>,
    }

    impl Pass {
        fn submitted_events(&self) -> usize {
            let name = <CheckpointSubmitted as ipc_observability::Traceable>::name();
            self.logs.lines().filter(|l| l.contains(name)).count()
        }
    }

    impl Relayer {
        fn new() -> Self {
            let state = Arc::new(Mutex::new(State::default()));
            state
                .lock()
                .unwrap()
                .checkpoints
                .insert(PERIOD, Signatures::None);
            let answered = state.clone();
            let (provider, requests) = answering_provider_mock(
                0,
                move |request| provider_answer(&answered, request),
                Duration::ZERO,
            );
            let directory = tempfile::tempdir().unwrap();
            let mut root = SubnetID::new_root(4);
            root.root_network_type = NetworkType::Btc;
            let manager = BottomUpCheckpointManager {
                metadata: CheckpointConfig {
                    parent: Subnet {
                        id: root,
                        config: SubnetConfig::Btc(BTCSubnet {
                            provider_http: "http://127.0.0.1:1".parse().unwrap(),
                            provider_timeout: None,
                            auth_token: None,
                        }),
                    },
                    child: Subnet {
                        id: subnet_id(),
                        config: SubnetConfig::Fevm(EVMSubnet {
                            provider_http: "http://127.0.0.1:1".parse().unwrap(),
                            provider_timeout: None,
                            auth_token: None,
                            registry_addr: Address::new_id(100),
                            gateway_addr: Address::new_id(101),
                        }),
                    },
                    period: PERIOD,
                },
                parent_handler: Arc::new(Box::new(provider)),
                child_handler: Arc::new(Box::new(SubnetMock(state.clone()))),
                finalization_blocks: 0,
                submission_semaphore: Arc::new(Semaphore::new(1)),
                keystore: Arc::new(RwLock::new(
                    PersistentKeyStore::new(directory.path().join("keys.json")).unwrap(),
                )),
            };
            Self {
                manager,
                state,
                requests,
                _directory: directory,
            }
        }

        /// The subnet heights of the `finalizecheckpointpsbt` calls, in order.
        fn attempted_heights(&self) -> Vec<ChainEpoch> {
            self.attempts()
                .iter()
                .map(|a| a["unsigned_psbt_base64"].as_str().unwrap().parse().unwrap())
                .collect()
        }

        /// The `finalizecheckpointpsbt` parameters, in order.
        fn attempts(&self) -> Vec<Value> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, r)| r["method"] == "finalizecheckpointpsbt")
                .map(|(_, r)| r["params"].clone())
                .collect()
        }

        /// A pass of the relayer while the subnet holds `signatures` for its checkpoint at
        /// `PERIOD`.
        async fn pass(&self, signatures: Signatures) -> Pass {
            self.state
                .lock()
                .unwrap()
                .checkpoints
                .insert(PERIOD, signatures);
            let before = self.attempts().len();
            let (result, logs) =
                logged(self.manager.submit_next_epoch(Some(Address::new_id(101)))).await;
            result.unwrap();
            let mut heights = self.attempted_heights().split_off(before);
            heights.sort_unstable();
            Pass {
                submissions: self.state.lock().unwrap().submissions.clone(),
                logs,
                metric: BOTTOMUP_CHECKPOINT_FINALIZED_HEIGHT.get(),
                attempts: self.attempts().len(),
                heights,
            }
        }

        /// Each `finalizecheckpointpsbt` call carries the Bitcoin signatures and the
        /// batch-transfer transaction of the subnet's checkpoint at its height.
        fn assert_attempts_carry_the_subnet_checkpoints(&self) {
            let attempts = self.attempts();
            let state = self.state.lock().unwrap();
            for attempt in attempts {
                let height: ChainEpoch = attempt["unsigned_psbt_base64"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let quorum = state.checkpoints[&height].quorum(height);
                let signatures: Vec<Vec<String>> = quorum
                    .signatures
                    .iter()
                    .map(|row| row.chunks(64).map(hex::encode).collect())
                    .collect();
                assert_eq!(attempt["signatures"], json!(signatures), "{height}");
                assert_eq!(
                    attempt["batch_transfer_tx_hex"],
                    json!(quorum.transfer_tx.0),
                    "{height}"
                );
            }
        }
    }

    /// Consecutive passes of one relayer while the subnet holds no Bitcoin signatures for a
    /// checkpoint, then signatures below the threshold of an input, then at every threshold. A
    /// waiting pass calls the provider only with signatures, logs the wait at info and no error,
    /// and submits nothing: no `CheckpointSubmitted`, the metric unchanged. The third pass reads
    /// the checkpoint again and submits it.
    #[tokio::test]
    async fn the_relayer_waits_at_info_for_bitcoin_signatures_and_submits_at_a_later_pass() {
        let _metric = METRIC.lock().await;
        BOTTOMUP_CHECKPOINT_FINALIZED_HEIGHT.set(0);
        let relayer = Relayer::new();

        let passes = [
            relayer.pass(Signatures::None).await,
            relayer.pass(Signatures::OneInputBelowThreshold).await,
            relayer.pass(Signatures::EveryInputAtThreshold).await,
        ];

        for (attempts, pass) in passes[..2].iter().enumerate() {
            let logs = &pass.logs;
            assert_eq!(pass.attempts, attempts, "{logs}");
            assert!(pass.submissions.is_empty(), "{logs}");
            assert!(!logs.contains("ERROR"), "{logs}");
            assert!(!logs.contains("submitted"), "{logs}");
            assert!(
                logs.lines()
                    .any(|l| l.contains(" INFO ") && l.contains("waiting for signatures")),
                "{logs}"
            );
            assert_eq!(pass.submitted_events(), 0, "{logs}");
            assert_eq!(pass.metric, 0);
        }
        assert!(
            passes[1]
                .logs
                .lines()
                .any(|l| l.contains(" INFO ") && l.contains("input 1 power 2 of 3")),
            "{}",
            passes[1].logs
        );

        let submitted = &passes[2];
        assert_eq!(submitted.attempts, 2);
        assert_eq!(submitted.submissions, vec![PERIOD]);
        assert_eq!(submitted.submitted_events(), 1, "{}", submitted.logs);
        assert_ne!(submitted.metric, 0);
        assert!(
            submitted
                .logs
                .contains("submitted bottom up checkpoint(10) in parent at height 7"),
            "{}",
            submitted.logs
        );
        let reads = relayer.state.lock().unwrap().bundle_reads.clone();
        assert_eq!(reads.iter().filter(|h| **h == PERIOD).count(), 3);
        let quorum = Signatures::EveryInputAtThreshold.quorum(PERIOD);
        let signatures: Vec<Vec<String>> = quorum
            .signatures
            .iter()
            .map(|row| row.chunks(64).map(hex::encode).collect())
            .collect();
        let last = relayer.attempts().pop().unwrap();
        assert_eq!(last["unsigned_psbt_base64"], json!(quorum.unsigned_psbt.0));
        assert_eq!(last["signatures"], json!(signatures));
        assert_eq!(last["batch_transfer_tx_hex"], json!(quorum.transfer_tx.0));
    }

    /// A checkpoint that waits for Bitcoin signatures does not hold back a later checkpoint.
    #[tokio::test]
    async fn the_relayer_attempts_a_later_checkpoint_after_one_that_waits_for_bitcoin_signatures() {
        let _metric = METRIC.lock().await;
        let relayer = Relayer::new();
        relayer
            .state
            .lock()
            .unwrap()
            .checkpoints
            .insert(2 * PERIOD, Signatures::EveryInputAtThreshold);

        let pass = relayer.pass(Signatures::OneInputBelowThreshold).await;

        let heights = relayer.attempted_heights();
        let first = heights.iter().position(|h| *h == PERIOD).unwrap();
        let later = heights.iter().position(|h| *h == 2 * PERIOD).unwrap();
        assert!(later > first, "{heights:?}");
        assert_eq!(pass.submissions, vec![2 * PERIOD]);
    }

    /// A recorded checkpoint whose batch-transfer transaction the monitor has not recorded, the
    /// last recorded checkpoint or below it, with recorded checkpoints up to the last: each pass
    /// sends again only that checkpoint, which the Bitcoin L1 node holds, for its batch-transfer
    /// transaction. Once the monitor records that transaction, no pass sends it.
    #[tokio::test]
    async fn the_relayer_sends_again_only_a_checkpoint_missing_its_batch_transfer_transaction() {
        let _metric = METRIC.lock().await;
        for last in [2 * PERIOD, 4 * PERIOD] {
            let case = format!("last recorded checkpoint at {last}");
            let relayer = Relayer::new();
            {
                let mut state = relayer.state.lock().unwrap();
                for height in (2..=last / PERIOD).map(|n| n * PERIOD) {
                    state
                        .checkpoints
                        .insert(height, Signatures::EveryInputAtThreshold);
                }
                state.recorded = (1..=last / PERIOD).map(|n| n * PERIOD).collect();
                state.missing_batch_transfer = vec![2 * PERIOD];
            }

            let mut passes = vec![];
            for _ in 0..3 {
                passes.push(relayer.pass(Signatures::EveryInputAtThreshold).await);
            }

            for pass in &passes {
                assert_eq!(pass.heights, vec![2 * PERIOD], "{case}: {}", pass.logs);
            }
            let first = &passes[0].logs;
            assert!(!first.contains("ERROR"), "{case}: {first}");
            assert!(
                first.lines().any(|l| l.contains(" INFO ")
                    && l.contains("already held by the Bitcoin L1 node: [\"c1\"]")),
                "{case}: {first}"
            );

            relayer.state.lock().unwrap().missing_batch_transfer.clear();
            for _ in 0..2 {
                let pass = relayer.pass(Signatures::EveryInputAtThreshold).await;
                assert!(pass.heights.is_empty(), "{case}: {:?}", pass.heights);
            }
            relayer.assert_attempts_carry_the_subnet_checkpoints();
        }
    }

    /// A checkpoint above the last recorded one is sent at each pass, held by the Bitcoin L1 node
    /// after the first (info, no error), until the monitor records it; then no pass sends it.
    #[tokio::test]
    async fn the_relayer_sends_a_checkpoint_again_at_each_pass_until_the_monitor_records_it() {
        let _metric = METRIC.lock().await;
        let relayer = Relayer::new();

        let mut passes = vec![];
        for _ in 0..3 {
            passes.push(relayer.pass(Signatures::EveryInputAtThreshold).await);
        }
        relayer.state.lock().unwrap().recorded.push(PERIOD);
        for _ in 0..2 {
            passes.push(relayer.pass(Signatures::EveryInputAtThreshold).await);
        }

        let heights: Vec<_> = passes.iter().map(|p| p.heights.clone()).collect();
        assert_eq!(
            heights,
            [vec![PERIOD], vec![PERIOD], vec![PERIOD], vec![], vec![]]
        );
        for pass in &passes[..2] {
            assert!(!pass.logs.contains("ERROR"), "{}", pass.logs);
        }
        assert!(
            passes[1].logs.lines().any(|l| l.contains(" INFO ")
                && l.contains("already held by the Bitcoin L1 node: [\"c1\",\"b1\"]")),
            "{}",
            passes[1].logs
        );
        relayer.assert_attempts_carry_the_subnet_checkpoints();
    }

    /// A quorum event above the last recorded checkpoint for a checkpoint below it: no pass sends
    /// that checkpoint again.
    #[tokio::test]
    async fn the_relayer_never_sends_again_for_itself_a_checkpoint_below_the_last_recorded_one() {
        let _metric = METRIC.lock().await;
        let relayer = Relayer::new();
        let first = relayer.pass(Signatures::EveryInputAtThreshold).await;
        assert_eq!(first.heights, vec![PERIOD]);
        {
            let mut state = relayer.state.lock().unwrap();
            state.recorded = vec![3 * PERIOD];
            state.later_events.insert(4 * PERIOD, PERIOD);
        }

        for _ in 0..3 {
            let pass = relayer.pass(Signatures::EveryInputAtThreshold).await;
            assert!(pass.heights.is_empty(), "{:?}", pass.heights);
        }
        relayer.assert_attempts_carry_the_subnet_checkpoints();
    }

    /// A checkpoint missing its batch-transfer transaction whose quorum event is also above the
    /// last recorded checkpoint: each pass sends it and the checkpoint above once.
    #[tokio::test]
    async fn the_relayer_sends_a_listed_checkpoint_with_a_later_quorum_event_once_per_pass() {
        let _metric = METRIC.lock().await;
        let relayer = Relayer::new();
        {
            let mut state = relayer.state.lock().unwrap();
            state
                .checkpoints
                .insert(2 * PERIOD, Signatures::EveryInputAtThreshold);
            state.recorded = vec![PERIOD];
            state.missing_batch_transfer = vec![PERIOD];
            state.later_events.insert(2 * PERIOD, PERIOD);
        }

        for _ in 0..3 {
            let pass = relayer.pass(Signatures::EveryInputAtThreshold).await;
            assert_eq!(pass.heights, vec![PERIOD, 2 * PERIOD], "{}", pass.logs);
        }
        relayer.assert_attempts_carry_the_subnet_checkpoints();
    }

    /// The monitor records a checkpoint between the relayer's two queries of a pass: the
    /// checkpoint is submitted at most once per pass, and its batch-transfer transaction at the
    /// next pass.
    #[tokio::test]
    async fn the_relayer_submits_a_checkpoint_recorded_between_its_queries_at_most_once_per_pass() {
        let _metric = METRIC.lock().await;
        let relayer = Relayer::new();
        relayer.state.lock().unwrap().recorded_after_query = Some(PERIOD);

        let first = relayer.pass(Signatures::EveryInputAtThreshold).await;
        let second = relayer.pass(Signatures::EveryInputAtThreshold).await;

        assert!(first.attempts <= 1, "{:?}", relayer.attempted_heights());
        assert_eq!(
            second.attempts - first.attempts,
            1,
            "{:?}",
            relayer.attempted_heights()
        );
    }
}
