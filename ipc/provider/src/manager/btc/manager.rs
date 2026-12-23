// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::str::FromStr;

use async_trait::async_trait;
use ethers::abi::ethereum_types;
use ethers::providers::Authorization;
use ethers::types::{Address as EthAddress, H256};
use http::HeaderValue;
use ipc_api::address::IPCAddress;
use ipc_api::checkpoint::{
    BitcoinCheckpointSignature, BitcoinCheckpointSignatureQuorum, BitcoinSignature, BitcoinTx,
    UnsignedPsbt,
};
use ipc_api::evm::payload_to_evm_address;
use ipc_api::subnet::{
    Asset, AssetKind, BtcConstructParams, BtcFundParams, BtcKillSubnetParams, ConstructParams,
    FundParams, KillSubnetParams, PermissionMode, PreFundParams, RewardParams,
};
use ipc_api::subnet::{BtcFee, BtcJoinParams, JoinParams};
use ipc_api::validator::Validator;
use ipc_api::{ethers_address_to_fil_address, token_amount_from_satoshi, token_amount_to_satoshi};
use reqwest::Client;
use serde_json::{json, Value};

use crate::checkpoint::SignaturesMissing;
use crate::config::subnet::SubnetConfig;
use crate::config::Subnet;
use crate::lotus::message::ipc::SubnetInfo;
use crate::manager::subnet::{
    BottomUpCheckpointRelayer, ExitTransaction, GetBlockHashResult, GetRewardedCollateralsResponse,
    SubnetGenesisInfo, TokenMetadata, TopDownFinalityQuery, TopDownQueryPayload, ValidatorRewarder,
};

use crate::manager::SubnetManager;
use anyhow::Result;

use anyhow::anyhow;
use fvm_shared::clock::ChainEpoch;
use fvm_shared::{address::Address, econ::TokenAmount};
use ipc_actors_abis::subnet_actor_activity_facet::ValidatorClaim;
use ipc_api::checkpoint::{
    consensus::ValidatorData, BottomUpCheckpoint, BottomUpCheckpointBundle, QuorumReachedEvent,
    Signature,
};
use ipc_api::cross::{IpcEnvelope, IpcMsgKind};
use ipc_api::staking::{
    StakingChange, StakingChangeRequest, StakingOperation, ValidatorInfo, ValidatorStakingInfo,
};
use ipc_api::subnet_id::{NetworkType, SubnetID, BTC_NAMESPACE};
use num_traits::Zero;

/// JSON-RPC error code for a Bitcoin height that the monitor has not processed
const MONITOR_BEHIND: i64 = -32004;
/// The provider's answer while the signatures of an input are below its threshold.
const SIGNATURES_MISSING: i64 = -32005;
/// The provider's answer to a transaction that needs the sender's confirmation
const NEEDS_CONFIRMATION: i64 = -32006;

/// A transaction refused without the sender's confirmation, for a high fee or a join near the
/// cutoff: the provider's error, with the fee rate it gives.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct NeedsConfirmation {
    /// In sat/vB
    pub fee_rate: u64,
    pub message: String,
}

/// Adds the sender's fee rate and confirmation to `request`.
fn with_fee(mut request: Value, fee: BtcFee) -> Value {
    if let Some(fee_rate) = fee.fee_rate {
        request["fee_rate"] = json!(fee_rate);
    }
    if fee.confirm {
        request["confirm"] = json!(true);
    }
    request
}
/// Methods that send a Bitcoin transaction, requested again while the answer is `MONITOR_BEHIND`
const RETRIED_METHODS: [&str; 7] = [
    "createsubnet",
    "joinsubnet",
    "fundsubnet",
    "stakecollateral",
    "unstakecollateral",
    "unstakeue",
    "killsubnet",
];
/// The time from the first request of a transaction after which a refusal for a monitor behind
/// the tip is returned
const RETRY_TIME: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone)]
pub struct BtcSubnetManager {
    client: Client,
    rpc_url: String,
}

impl BtcSubnetManager {
    pub fn new(subnet: &Subnet) -> Result<Self> {
        let url = subnet.rpc_http().clone();
        let auth_token = subnet.auth_token();

        match &subnet.config {
            SubnetConfig::Btc(config) => config,
            _ => return Err(anyhow!("Unsupported subnet configuration")),
        };

        let mut client = Client::builder();

        if let Some(auth_token) = auth_token {
            let auth = Authorization::Bearer(auth_token);
            let mut auth_value = HeaderValue::from_str(&auth.to_string())?;
            auth_value.set_sensitive(true);

            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::AUTHORIZATION, auth_value);

            client = client.default_headers(headers);
        }

        if let Some(timeout) = subnet.rpc_timeout() {
            client = client.timeout(timeout);
        }

        let client = client.build()?;

        // TODO: implement a Bitcoin IPC provider interface
        Ok(Self {
            client,
            rpc_url: url.to_string(),
        })
    }

    /// Sends a JSON-RPC request and returns the response.
    async fn post(&self, method: &str, body: &Value) -> Result<Value> {
        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "{method} request failed with status: {}",
                resp.status()
            ));
        }
        Ok(resp.json::<Value>().await?)
    }

    /// Calls a JSON-RPC method and returns its `result`, or the error. A transaction that the
    /// provider refuses while its monitor has not processed the Bitcoin block at
    /// `tip − CONFIRMATIONS − 1` is requested again once a second, for at most 30 seconds.
    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": method,
            "id": 1,
            "params": params,
        });
        let deadline = tokio::time::Instant::now() + RETRY_TIME;
        let mut data = self.post(method, &body).await?;
        while RETRIED_METHODS.contains(&method)
            && data
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64)
                == Some(MONITOR_BEHIND)
        {
            tracing::info!("{method}: the provider's monitor is behind the Bitcoin tip, retrying");
            let retry = async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                self.post(method, &body).await
            };
            match tokio::time::timeout_at(deadline, retry).await {
                Ok(next) => data = next?,
                Err(_) => break,
            }
        }
        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let details = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let message =
                format!("JSON-RPC error: code={code}, message={message}, details={details}");
            let fee_rate = err_obj.pointer("/data/fee_rate").and_then(Value::as_u64);
            return match (code, fee_rate) {
                (NEEDS_CONFIRMATION, Some(fee_rate)) => {
                    Err(NeedsConfirmation { fee_rate, message }.into())
                }
                _ => Err(anyhow!(message)),
            };
        }
        data.get("result")
            .cloned()
            .ok_or_else(|| anyhow!("{method}: no result"))
    }

    fn hex_array<const N: usize>(value: &Value, what: &str) -> Result<[u8; N]> {
        let s = value
            .as_str()
            .ok_or_else(|| anyhow!("{what} is not a string"))?;
        hex::decode(s)
            .ok()
            .and_then(|b| <[u8; N]>::try_from(b).ok())
            .ok_or_else(|| anyhow!("{what} is not {N} bytes in hex"))
    }

    /// `geteotsrecords`: the EOTS keys and EOTS nonce commitments recorded in Bitcoin blocks above
    /// `after_bitcoin_height`, and the latest checkpoint, at `max_bitcoin_height` or at the
    /// latest processed Bitcoin height.
    pub async fn eots_records(
        &self,
        subnet_id: &SubnetID,
        after_bitcoin_height: Option<u64>,
        max_bitcoin_height: Option<u64>,
    ) -> Result<ipc_api::eots::EotsRecords> {
        let result = self
            .rpc_call(
                "geteotsrecords",
                json!({
                    "subnet_id": subnet_id.to_string(),
                    "after_block_height": after_bitcoin_height,
                    "max_block_height": max_bitcoin_height,
                }),
            )
            .await?;
        let keys = result["eots_keys"]
            .as_array()
            .ok_or_else(|| anyhow!("geteotsrecords: eots_keys is not a list"))?
            .iter()
            .map(|e| {
                let key = ipc_api::eots::EotsKey {
                    validator: Self::hex_array(&e["pubkey"], "pubkey")?,
                    pk_eots: Self::hex_array(&e["pk_eots"], "pk_eots")?,
                };
                let commitments = e["commitments"]
                    .as_array()
                    .ok_or_else(|| anyhow!("geteotsrecords: commitments is not a list"))?
                    .iter()
                    .map(Self::recorded_commitment)
                    .collect::<Result<_>>()?;
                Ok((key, commitments))
            })
            .collect::<Result<_>>()?;
        let checkpoint = &result["checkpoint"];
        let checkpoint = if checkpoint.is_null() {
            None
        } else {
            Some(ipc_api::eots::LatestCheckpoint {
                height: checkpoint["checkpoint_height"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("checkpoint_height"))?,
                block_hash: Self::hex_array(&checkpoint["checkpoint_hash"], "checkpoint_hash")?,
                killed: checkpoint["is_kill_checkpoint"].as_bool().unwrap_or(false),
                bitcoin_height: checkpoint["block_height"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("checkpoint block_height"))?,
            })
        };
        Ok(ipc_api::eots::EotsRecords {
            bitcoin_height: result["block_height"]
                .as_u64()
                .ok_or_else(|| anyhow!("block_height"))?,
            keys,
            checkpoint,
        })
    }

    fn recorded_commitment(c: &Value) -> Result<ipc_api::eots::RecordedCommitment> {
        Ok(ipc_api::eots::RecordedCommitment {
            commitment: ipc_eots::EotsNonceCommitment {
                start: c["start"].as_u64().ok_or_else(|| anyhow!("start"))?,
                count: c["count"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| anyhow!("count"))?,
                root: Self::hex_array(&c["root"], "root")?,
            },
            block_height: c["block_height"]
                .as_u64()
                .ok_or_else(|| anyhow!("block_height"))?,
        })
    }

    /// `signeotsvote`: this validator's EOTS vote for a subnet block.
    pub async fn sign_eots_vote(
        &self,
        subnet_id: &SubnetID,
        height: u64,
        block_hash: &[u8; 32],
    ) -> Result<ipc_eots::EotsVote> {
        let v = self
            .rpc_call(
                "signeotsvote",
                json!({
                    "subnet_id": subnet_id.to_string(),
                    "height": height,
                    "block_hash": hex::encode(block_hash),
                }),
            )
            .await?;
        let signature: [u8; 64] = Self::hex_array(&v["signature"], "signature")?;
        Ok(ipc_eots::EotsVote {
            pk_eots: Self::hex_array(&v["pk_eots"], "pk_eots")?,
            height: v["height"].as_u64().ok_or_else(|| anyhow!("height"))?,
            block_hash: Self::hex_array(&v["block_hash"], "block_hash")?,
            signature: ipc_eots::EotsVote::signature_from_bytes(&signature),
            start: v["start"].as_u64().ok_or_else(|| anyhow!("start"))?,
            proof: v["proof"]
                .as_array()
                .ok_or_else(|| anyhow!("proof"))?
                .iter()
                .map(|p| Self::hex_array(p, "proof element"))
                .collect::<Result<Vec<_>>>()?,
        })
    }

    /// `signslash`: this validator's pre-signature of the slash transaction of an output.
    pub async fn sign_slash(
        &self,
        subnet_id: &SubnetID,
        txid: &str,
        vout: u32,
    ) -> Result<ipc_api::eots::SlashPreSignature> {
        let v = self
            .rpc_call(
                "signslash",
                json!({ "subnet_id": subnet_id.to_string(), "txid": txid, "vout": vout }),
            )
            .await?;
        let signature: [u8; 64] = Self::hex_array(&v["signature"], "signature")?;
        Ok(ipc_api::eots::SlashPreSignature {
            txid: txid.to_string(),
            vout,
            signature: signature.to_vec(),
        })
    }

    /// `getunslashableoutputs`: the accepted collateral UTXOs and unbonding outputs that are
    /// unspent and not slashable yet.
    /// The validator's fee estimate in sat/vB, sent with its checkpoint signatures.
    pub async fn fee_estimate(&self) -> Result<u64> {
        let result = self.rpc_call("getfeeestimate", json!({})).await?;
        result
            .as_u64()
            .ok_or_else(|| anyhow!("getfeeestimate: not a whole number: {result}"))
    }

    pub async fn get_unslashable_outputs(
        &self,
        subnet_id: &SubnetID,
    ) -> Result<Vec<ipc_api::eots::UnslashableOutput>> {
        let result = self
            .rpc_call(
                "getunslashableoutputs",
                json!({ "subnet_id": subnet_id.to_string() }),
            )
            .await?;
        result
            .as_array()
            .ok_or_else(|| anyhow!("getunslashableoutputs: not a list"))?
            .iter()
            .map(|o| {
                Ok(ipc_api::eots::UnslashableOutput {
                    txid: o["txid"]
                        .as_str()
                        .ok_or_else(|| anyhow!("txid"))?
                        .to_string(),
                    vout: o["vout"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| anyhow!("vout"))?,
                    keys: o["keys"]
                        .as_array()
                        .ok_or_else(|| anyhow!("keys"))?
                        .iter()
                        .map(|k| {
                            Ok((
                                Self::hex_array(&k[0], "key")?,
                                k[1].as_u64().ok_or_else(|| anyhow!("power"))?,
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?,
                    threshold: o["threshold"]
                        .as_u64()
                        .ok_or_else(|| anyhow!("threshold"))?,
                    signer: o["signer"].as_bool().unwrap_or(false),
                })
            })
            .collect()
    }

    async fn get_block_hash_inner(&self, height: ChainEpoch) -> Result<H256> {
        tracing::info!("getting block hash for height: {height:}");
        let body = json!({
            "jsonrpc": "2.0",
            "method": "getblockhash",
            "id": 1,
            "params": {
                "height": height,
            }
        });
        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "getblockhash request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let block_hash = data
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Field result not found"))?;

        let block_hash = H256::from_str(block_hash)?;
        Ok(block_hash)
    }

    /// Parse reward params from a JSON value.
    /// Returns Ok(None) if "reward" is not found.
    /// Returns Ok(Some(...)) if "reward" is found and all required params parse.
    /// Returns Err if "reward" is found but any required param is missing or invalid.
    fn _parse_reward_params(value: &Value) -> Result<Option<RewardParams>, anyhow::Error> {
        let reward = match value.get("reward") {
            Some(r) => r,
            None => return Ok(None),
        };

        let activation_height = reward
            .get("activation_height")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("reward.activation_height missing or invalid"))?;
        let snapshot_length = reward
            .get("snapshot_length")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("reward.snapshot_length missing or invalid"))?;

        Ok(Some(RewardParams {
            activation_height,
            snapshot_length,
        }))
    }
}

#[async_trait]
impl SubnetManager for BtcSubnetManager {
    async fn create_subnet(
        &self,
        _from: Option<Address>,
        params: ConstructParams,
    ) -> Result<Address> {
        let params: BtcConstructParams = match params {
            ConstructParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            ConstructParams::Btc(params) => params,
        };
        tracing::info!("creating subnet on btc with params: {params:?}");

        let result = self
            .rpc_call(
                "createsubnet",
                with_fee(json!({
                    "min_validator_stake":     token_amount_to_satoshi(params.min_validator_stake)?,
                    "power_unit_exponent":     params.power_unit_exponent,
                    "min_validators":          params.min_validators,
                    "bottomup_check_period":   params.bottomup_check_period,
                    "active_validators_limit": params.active_validators_limit,
                    "min_cross_msg_fee":       token_amount_to_satoshi(params.min_cross_msg_fee)?,
                    "whitelist":               params.validator_whitelist,
                    "epoch_length":            params.epoch_length,
                    "min_timeout":             params.min_timeout,
                    "max_timeout":             params.max_timeout,
                    "min_deposit":             token_amount_to_satoshi(params.min_deposit)?,
                    "kill_vote_period":        params.kill_vote_period,
                    "kill_delay_period":       params.kill_delay_period,
                }), params.fee),
            )
            .await?;

        let subnet_id = result
            .get("subnet_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.subnet_id' in JSON-RPC response"))?;

        tracing::info!("New subnet created with ID: {subnet_id}");

        let subnet_id = SubnetID::from_str(subnet_id)?;
        let new_child = subnet_id
            .children_as_ref()
            .last()
            .ok_or_else(|| anyhow!("Newly created subnet must have a child in ID"))?;

        Ok(*new_child)
    }

    async fn join_subnet(&self, params: JoinParams) -> Result<ChainEpoch> {
        let params: BtcJoinParams = match params {
            JoinParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            JoinParams::Btc(params) => params,
        };

        tracing::info!("joining subnet on btc with params: {params:?}");

        let mut request = json!({
            "subnet_id":        params.subnet_id.to_string(),
            "pubkey":           params.public_key,
            "collateral":       token_amount_to_satoshi(params.collateral)?,
            "ip":               params.ip,
            "backup_address":   params.backup_address,
        });
        if let Some(epochs) = params.epochs {
            request["epochs"] = json!(epochs);
        }
        if let Some((start, count)) = params.eots_nonces {
            request["eots_nonce_start"] = json!(start);
            request["eots_nonce_count"] = json!(count);
        }
        tracing::trace!("Request params: {request:?}");

        let result = self
            .rpc_call("joinsubnet", with_fee(request, params.fee))
            .await?;
        let tx_id = result
            .get("join_txid")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.join_txid' in JSON-RPC response"))?;

        tracing::info!("Joined subnet with txid: {tx_id}");

        let current_height = self.chain_head_height().await?;
        Ok(current_height)
    }

    async fn pre_fund(&self, _params: PreFundParams) -> Result<()> {
        anyhow::bail!("pre-fund on bitcoin is not supported")
    }

    async fn pre_release(
        &self,
        subnet: SubnetID,
        _from: Address,
        _amount: TokenAmount,
    ) -> Result<()> {
        tracing::info!("pre-release subnet on btc with params: {subnet:?}");
        todo!()
    }

    async fn stake(&self, params: JoinParams) -> Result<()> {
        let params: BtcJoinParams = match params {
            JoinParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            JoinParams::Btc(params) => params,
        };

        tracing::info!("staking subnet on btc with params: {params:?}");
        self.rpc_call(
            "stakecollateral",
            with_fee(
                json!({
                    "subnet_id":     params.subnet_id.to_string(),
                    "amount":        token_amount_to_satoshi(params.collateral)?,
                    "pubkey":        params.public_key,
                }),
                params.fee,
            ),
        )
        .await?;

        tracing::info!("stakecollateral request successful");
        Ok(())
    }

    async fn unstake(&self, params: JoinParams) -> Result<()> {
        let params: BtcJoinParams = match params {
            JoinParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            JoinParams::Btc(params) => params,
        };

        tracing::info!("unstaking subnet on btc with params: {params:?}");

        // We don't need to send the public key because the RPC method
        // will use the one from the wallet.
        self.rpc_call(
            "unstakecollateral",
            json!({
                "subnet_id":     params.subnet_id.to_string(),
                "amount":        token_amount_to_satoshi(params.collateral)?,
            }),
        )
        .await?;

        let current_height = self.chain_head_height().await?;
        tracing::info!("unstakecollateral submitted at height {current_height}");

        Ok(())
    }

    async fn unstake_ue(&self, subnet: SubnetID, fee: BtcFee) -> Result<ExitTransaction> {
        tracing::info!("unstake-ue on btc for subnet {subnet}");

        // The exit transaction of this validator's collateral UTXOs
        let request = with_fee(json!({ "subnet_id": subnet.to_string() }), fee);
        let result = self.rpc_call("unstakeue", request).await?;
        let txid = result
            .get("txid")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.txid' in JSON-RPC response"))?;
        let amount = result
            .get("amount")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("Missing 'result.amount' in JSON-RPC response (txid {txid})"))?;
        let address = result
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                anyhow!("Missing 'result.address' in JSON-RPC response (txid {txid})")
            })?;
        tracing::info!(
            "unstake-ue submitted: txid {txid}, {amount} sats of collateral spent, paid minus the fee to {address}"
        );
        Ok(ExitTransaction {
            txid: txid.to_string(),
            amount,
            address: address.to_string(),
        })
    }

    async fn import_validator_key(
        &self,
        subnet: SubnetID,
        path: &std::path::Path,
    ) -> Result<String> {
        let result = self
            .rpc_call(
                "importvalidatorkey",
                json!({ "subnet_id": subnet.to_string(), "path": path }),
            )
            .await?;
        let pubkey = result
            .get("pubkey")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.pubkey' in JSON-RPC response"))?;
        Ok(pubkey.to_string())
    }

    async fn import_eots_key(
        &self,
        subnet: SubnetID,
        path: &std::path::Path,
        nonce_seed_path: &std::path::Path,
    ) -> Result<String> {
        let result = self
            .rpc_call(
                "importeotskey",
                json!({
                    "subnet_id": subnet.to_string(),
                    "path": path,
                    "nonce_seed_path": nonce_seed_path,
                }),
            )
            .await?;
        let pk_eots = result
            .get("pk_eots")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.pk_eots' in JSON-RPC response"))?;
        Ok(pk_eots.to_string())
    }

    async fn leave_subnet(&self, subnet: SubnetID, _from: Address) -> Result<()> {
        tracing::info!("leaving subnet on btc with params: {subnet:?}");
        todo!()
    }

    async fn kill_subnet(&self, params: KillSubnetParams) -> Result<()> {
        let params: BtcKillSubnetParams = match params {
            KillSubnetParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            KillSubnetParams::Btc(params) => params,
        };

        tracing::info!("killing subnet on btc with params: {:?}", params.subnet_id);

        // We don't need to send the public key because the RPC method
        // will use the one from the wallet, same as in unstakecollateral.
        self.rpc_call(
            "killsubnet",
            json!({
                "subnet_id":     params.subnet_id.to_string(),
            }),
        )
        .await?;

        let current_height = self.chain_head_height().await?;
        tracing::info!("killsubnet submitted at height {current_height}");

        Ok(())
    }

    async fn list_child_subnets(
        &self,
        gateway_addr: Address,
    ) -> Result<HashMap<SubnetID, SubnetInfo>> {
        tracing::info!("listing child subnets on btc with params: {gateway_addr:?}");
        todo!()
    }

    async fn claim_collateral(&self, subnet: SubnetID, _from: Address) -> Result<()> {
        tracing::info!("claiming collateral on btc with params: {subnet:?}");
        todo!()
    }

    async fn fund(&self, params: FundParams) -> Result<ChainEpoch> {
        let params: BtcFundParams = match params {
            FundParams::Eth(_) => return Err(anyhow!("Unsupported subnet configuration")),
            FundParams::Btc(params) => params,
        };
        tracing::info!("funding on btc with params: {params:?}");

        let request = json!({
            "subnet_id":        params.subnet_id.to_string(),
            "amount":           token_amount_to_satoshi(params.amount)?,
            "address":          payload_to_evm_address(params.dst_address.payload())?,
        });
        tracing::trace!("Request params: {request:?}");

        self.rpc_call("fundsubnet", with_fee(request, params.fee))
            .await?;

        let current_height = self.chain_head_height().await?;
        Ok(current_height)
    }

    async fn approve_token(
        &self,
        subnet: SubnetID,
        _from: Address,
        _amount: TokenAmount,
    ) -> Result<ChainEpoch> {
        tracing::info!("approving token on btc with params: {subnet:?}");
        todo!()
    }

    async fn fund_with_token(
        &self,
        subnet: SubnetID,
        _from: Address,
        _to: Address,
        _amount: TokenAmount,
    ) -> Result<ChainEpoch> {
        tracing::info!("funding with token on btc with params: {subnet:?}");
        todo!()
    }

    async fn release(
        &self,
        _gateway_addr: Option<Address>,
        _from: Address,
        _to: Address,
        _amount: TokenAmount,
    ) -> Result<ChainEpoch> {
        tracing::info!("releasing on btc");
        unimplemented!(
            "release on bitcoin is not supported, it is not meant to be used as a child subnet"
        )
    }

    async fn transfer(
        &self,
        _gateway_addr: Option<Address>,
        _from: Address,
        _to: Address,
        _amount: TokenAmount,
        _dst_subnet: SubnetID,
    ) -> Result<ChainEpoch> {
        unimplemented!(
            "transfer on bitcoin is not supported, it is not meant to be used as a child subnet"
        );
    }

    async fn transfer_erc_token(
        &self,
        _gateway_addr: Option<Address>,
        _from: Address,
        _to: Address,
        _local_token: Address,
        _amount: TokenAmount,
        _dst_subnet: SubnetID,
    ) -> Result<ChainEpoch> {
        unimplemented!(
            "transfer_erc_token on bitcoin is not supported, it is not meant to be used as a child subnet"
        )
    }

    async fn get_wrapped_token(
        &self,
        _gateway_addr: Option<Address>,
        _home_subnet: SubnetID,
        _home_token: Address,
    ) -> Result<Address> {
        Err(anyhow!(
            "get_wrapped_token is only supported on EVM child subnets, not the Bitcoin parent"
        ))
    }

    async fn get_token_metadata(
        &self,
        _gateway_addr: Option<Address>,
        _home_subnet: SubnetID,
        _home_token: Address,
    ) -> Result<TokenMetadata> {
        Err(anyhow!(
            "get_token_metadata is only supported on EVM child subnets, not the Bitcoin parent"
        ))
    }

    async fn propagate(
        &self,
        subnet: SubnetID,
        _gateway_addr: Address,
        _from: Address,
        _postbox_msg_key: Vec<u8>,
    ) -> Result<()> {
        tracing::info!("propagating on btc with params: {subnet:?}");
        todo!()
    }

    async fn send_value(&self, _from: Address, _too: Address, _amount: TokenAmount) -> Result<()> {
        tracing::info!("sending value on btc with params");
        todo!()
    }

    async fn wallet_balance(&self, address: &Address) -> Result<TokenAmount> {
        tracing::info!("getting wallet balance on btc with params: {address:?}");
        unimplemented!("getting balances of addresses on bitcoin is not supported")
    }

    async fn get_chain_id(&self) -> Result<String> {
        tracing::info!("getting chain id");
        todo!()
    }

    async fn get_commit_sha(&self) -> Result<[u8; 32]> {
        tracing::info!("getting commit sha");
        todo!()
    }

    async fn get_subnet_supply_source(&self, subnet: &SubnetID) -> Result<Asset> {
        tracing::info!("getting subnet supply source on btc with params: {subnet:?}");
        todo!()
    }

    async fn get_genesis_info(&self, subnet_id: &SubnetID) -> Result<SubnetGenesisInfo> {
        tracing::info!("getting genesis info on btc with params: {subnet_id:?}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getgenesisinfo",
            "id": 1,
            "params": {
                "subnet_id": subnet_id.to_string(),
            }
        });

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "btc getgenesisinfo request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let result = data
            .get("result")
            .ok_or_else(|| anyhow!("No result found"))?;

        tracing::debug!("btc manager get genesis info result: {result:#?}");

        // Check if subnet is bootstrapped
        if !result
            .get("bootstrapped")
            .and_then(Value::as_bool)
            .unwrap_or_default()
        {
            return Err(anyhow!("Subnet not bootstrapped"));
        }

        // Extract create_subnet_msg parameters
        let create_subnet_msg = result
            .get("create_subnet_msg")
            .ok_or_else(|| anyhow!("No create_subnet_msg found"))?;

        let min_validator_stake = create_subnet_msg
            .get("min_validator_stake")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("Invalid min_validator_stake"))?;

        let active_validators_limit = create_subnet_msg
            .get("active_validators_limit")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("Invalid active_validators_limit"))?;

        // Ensure active_validators_limit fits in u16
        if active_validators_limit > u16::MAX as u64 {
            return Err(anyhow!("active_validators_limit exceeds maximum u16 value"));
        }

        let bottomup_check_period = create_subnet_msg
            .get("bottomup_check_period")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("Invalid bottomup_check_period"))?;

        let power_unit_exponent = create_subnet_msg
            .get("power_unit_exponent")
            .and_then(Value::as_u64)
            .and_then(|p| u8::try_from(p).ok())
            .ok_or_else(|| anyhow!("Invalid power_unit_exponent"))?;
        // The genesis validators have one unit of power each
        let power_unit = token_amount_from_satoshi(10u64.pow(u32::from(power_unit_exponent)));

        // Every whitelist member has a subnet account from genesis
        let whitelist = create_subnet_msg
            .get("whitelist")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("No whitelist found"))?;
        let mut genesis_balances = BTreeMap::new();
        for key in whitelist {
            let key = key
                .as_str()
                .and_then(|k| hex::decode(k).ok())
                .ok_or_else(|| anyhow!("Invalid whitelist key"))?;
            let addr = ethers_address_to_fil_address(&eth_address_of_x_only_key(&key)?)?;
            genesis_balances
                .entry(addr)
                .or_insert_with(TokenAmount::zero);
        }

        // Extract genesis validators
        let genesis_validators = result
            .get("genesis_validators")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("No genesis_validators found"))?;

        let validators = genesis_validators
            .iter()
            .filter_map(|v| {
                let subnet_address = v.get("subnet_address")?.as_str()?;
                let pubkey = v.get("pubkey")?.as_str()?;
                let pubkey = hex::decode(pubkey).ok()?;

                let addr = ethers::types::Address::from_str(subnet_address).ok()?;
                let addr = ethers_address_to_fil_address(&addr).ok()?;

                // Recreate a compressed pubkey (with even y-coordinate)
                let mut metadata: Vec<u8> = Vec::with_capacity(33);
                metadata.push(0x02);
                metadata.extend(pubkey);

                let weight = power_unit.clone();

                let v = Validator {
                    addr,
                    metadata,
                    weight,
                };

                Some(v)
            })
            .collect();

        let min_collateral = token_amount_from_satoshi(min_validator_stake);

        // Reward config is read from env (ACTIVATION_HEIGHT / SNAPSHOT_LENGTH) so the
        // monitor and the subnet genesis derive snapshot boundaries from one source of
        // truth. Enabled only when EMISSION_CHAIN_FEATURES=true; the values must match
        // the monitor's .env or snapshot lookups in get_rewarded_collaterals will miss.
        let reward = if env::var("EMISSION_CHAIN_FEATURES")
            .map(|v| v == "true")
            .unwrap_or(false)
        {
            let activation_height = env::var("ACTIVATION_HEIGHT")
                .map_err(|_| {
                    anyhow!("ACTIVATION_HEIGHT must be set when EMISSION_CHAIN_FEATURES=true")
                })?
                .parse::<u64>()
                .map_err(|_| anyhow!("ACTIVATION_HEIGHT must be a valid u64"))?;
            let snapshot_length = env::var("SNAPSHOT_LENGTH")
                .map_err(|_| {
                    anyhow!("SNAPSHOT_LENGTH must be set when EMISSION_CHAIN_FEATURES=true")
                })?
                .parse::<u64>()
                .map_err(|_| anyhow!("SNAPSHOT_LENGTH must be a valid u64"))?;
            tracing::info!(
                "emission chain reward params enabled: activation_height={activation_height}, snapshot_length={snapshot_length}"
            );
            Some(RewardParams {
                activation_height,
                snapshot_length,
            })
        } else {
            tracing::info!("emission chain reward params disabled (set EMISSION_CHAIN_FEATURES=true to enable)");
            None
        };

        Ok(SubnetGenesisInfo {
            active_validators_limit: active_validators_limit as u16,
            bottom_up_checkpoint_period: bottomup_check_period,
            power_unit_exponent: Some(power_unit_exponent),
            genesis_epoch: result
                .get("genesis_block_height")
                // TODO recheck parsing + casting
                .and_then(Value::as_i64)
                .unwrap_or(0),
            // TODO impl majority_percentage
            majority_percentage: 66, // Default value as per the original implementation
            min_collateral,
            validators,
            genesis_balances,
            permission_mode: PermissionMode::Collateral,
            supply_source: Asset {
                kind: AssetKind::Native,
                token_address: None,
            },
            reward,
        })
    }

    async fn add_bootstrap(
        &self,
        subnet: &SubnetID,
        _from: &Address,
        _endpoint: String,
    ) -> Result<()> {
        tracing::info!("adding bootstrap on btc with params: {subnet:?}");
        todo!()
    }

    async fn list_bootstrap_nodes(&self, subnet: &SubnetID) -> Result<Vec<String>> {
        tracing::info!("listing bootstrap nodes on btc with params: {subnet:?}");
        todo!()
    }

    async fn get_validator_info(
        &self,
        subnet: &SubnetID,
        _validator: &Address,
    ) -> Result<ValidatorInfo> {
        tracing::info!("getting validator info on btc with params: {subnet:?}");
        todo!()
    }

    async fn list_validators(&self, subnet: &SubnetID) -> Result<Vec<(Address, ValidatorInfo)>> {
        tracing::info!("list validators on btc with params: {subnet:?}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getsubnet",
            "id": 1,
            "params": {
                "subnet_id": subnet.to_string(),
            }
        });

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "btc getsubnet request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let result = data
            .get("result")
            .ok_or_else(|| anyhow!("No result found"))?;

        let mut validators = Vec::new();

        // parse current committee from response
        let current_committee = result
            .get("committee")
            .and_then(|v| v.get("validators"))
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("Field committee.validators not found in the response"))?;

        validators.extend(get_validators_from_response(current_committee, true)?);

        // parse waiting committee from response, if it exists
        match result
            .get("waiting_committee")
            .and_then(|v| v.get("validators"))
            .and_then(Value::as_array)
        {
            Some(waiting_committee) => {
                validators.extend(get_validators_from_response(waiting_committee, false)?);
            }
            None => {
                tracing::info!("no waiting committee found in response");
            }
        }

        Ok(validators)
    }

    async fn set_federated_power(
        &self,
        _from: &Address,
        subnet: &SubnetID,
        _validators: &[Address],
        _public_keys: &[Vec<u8>],
        _federated_power: &[u128],
    ) -> Result<ChainEpoch> {
        tracing::info!("setting federated power on btc with params: {subnet:?}");
        todo!()
    }

    async fn get_subnet_collateral_source(&self, subnet: &SubnetID) -> Result<Asset> {
        tracing::info!("setting subnet collateral source on btc with params: {subnet:?}");
        todo!()
    }

    /// This function asks the parent subnet (bitcoin) to generate the required transaction for the given `checkpoint` and `subnet_id` and sign it.
    async fn get_checkpoint_transaction(
        &self,
        subnet_id: &SubnetID,
        checkpoint: BottomUpCheckpoint,
        slash_signatures: Vec<ipc_api::eots::SlashPreSignature>,
        parent_finality: u64,
        previous_parent_finality: Option<u64>,
        fee_rate: u32,
        earlier_checkpoints: Vec<(u64, ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum)>,
    ) -> Result<BitcoinCheckpointSignature> {
        tracing::debug!("Creating bitcoin signatures for checkpoint: {checkpoint:?}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "gencheckpointpsbt",
            "id": 1,
            "params": gen_checkpoint_psbt_params(
                subnet_id,
                checkpoint,
                slash_signatures,
                parent_finality,
                previous_parent_finality,
                fee_rate,
                earlier_checkpoints,
            )?,
        });

        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "gencheckpointpsbt request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let unsigned_psbt = data
            .get("result")
            .and_then(|r| r.get("unsigned_psbt_base64"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing 'result.unsigned_psbt_base64' in JSON-RPC response"))?
            .to_string();

        // The RPC call returns one signature for each input in the PSBT, hex encoded.
        // We decode each signature and flatten the result into a single vector of bytes,
        // which we then store in the `PsbtSignature` struct.
        // When these signatures are submitted to the `finalizecheckpointpsbt` RPC call,
        // they must be split again (see `split_signatures_and_zip_with_signatories`).
        let signature = data
            .get("result")
            .and_then(|r| r.get("psbt_inputs_signatures"))
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("Missing 'result.psbt_inputs_signatures' in JSON-RPC response for checkpoint"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| {
                        anyhow!(
                            "Invalid entry in 'result.psbt_inputs_signatures' in JSON-RPC response for checkpoint"
                        )
                    })
                    .and_then(|s| {
                        hex::decode(s)
                            .map_err(|e| anyhow!("decoding bitcoin signature failed: {}", e))
                    })
            })
            .collect::<Result<Vec<Vec<u8>>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<u8>>();

        let transfer_tx = match data
            .get("result")
            .and_then(|r| r.get("batch_transfer_tx_hex"))
        {
            Some(v) if v.is_null() => "".to_string(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| anyhow!("'batch_transfer_tx_hex' is not a string"))?
                .to_string(),
            None => "".to_string(),
        };

        tracing::info!("BtcSubnetManager obtained checkpoint PSBT and signatures.");

        Ok(BitcoinCheckpointSignature {
            unsigned_psbt: UnsignedPsbt(unsigned_psbt),
            signature,
            transfer_tx: BitcoinTx(transfer_tx),
        })
    }

    async fn get_rewarded_collaterals(
        &self,
        snapshot_number: u64,
    ) -> Result<GetRewardedCollateralsResponse> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "getrewardedcollaterals",
            "id": 1,
            "params": {
                "snapshot": snapshot_number,
            }
        });

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "getrewardedcollaterals request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}",
                code,
                message
            ));
        }

        let result = data
            .get("result")
            .ok_or_else(|| anyhow!("Field result not found"))?;

        let collaterals_arr = result
            .get("collaterals")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("collaterals array not found"))?;

        let collaterals = collaterals_arr
            .iter()
            .map(|v| {
                let arr = v
                    .as_array()
                    .ok_or_else(|| anyhow!("invalid collateral entry"))?;
                let addr_str = arr
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("address not found"))?;
                let amount = arr
                    .get(1)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow!("amount not found"))?;
                let addr = EthAddress::from_str(addr_str)
                    .map_err(|e| anyhow!("invalid address: {}", e))?;
                Ok((addr, amount))
            })
            .collect::<Result<Vec<_>>>()?;

        let total_rewarded_collateral = result
            .get("total_rewarded_collateral")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("total_rewarded_collateral not found"))?;

        let snapshot = result
            .get("snapshot")
            .and_then(Value::as_u64)
            .unwrap_or(snapshot_number);

        Ok(GetRewardedCollateralsResponse {
            collaterals,
            total_rewarded_collateral,
            snapshot,
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[async_trait]
impl BottomUpCheckpointRelayer for BtcSubnetManager {
    async fn submit_checkpoint(
        &self,
        _submitter: &Option<Address>,
        checkpoint: BottomUpCheckpoint,
        _signatures: Vec<Signature>,
        _signatories: Vec<Address>,
        bitcoin_signatures: Option<BitcoinCheckpointSignatureQuorum>,
    ) -> anyhow::Result<ChainEpoch> {
        tracing::trace!("submitting checkpoint on btc with params: {checkpoint:?}");
        let bitcoin_signatures = match bitcoin_signatures {
            Some(signatures) => signatures,
            None => {
                return Err(anyhow!(
                    "Submitting checkpoint on bitcoin requires bitcoin_signatures"
                ));
            }
        };
        if bitcoin_signatures.signatures.is_empty() {
            return Err(anyhow::Error::msg(SignaturesMissing(
                "the subnet holds no Bitcoin signatures".to_owned(),
            )));
        }

        let signatures_json = chunked_signatures(bitcoin_signatures.signatures);

        let body = json!({
            "jsonrpc": "2.0",
            "method": "finalizecheckpointpsbt",
            "id": 1,
            "params": {
                "subnet_id":            checkpoint.subnet_id.to_string(),
                "unsigned_psbt_base64": bitcoin_signatures.unsigned_psbt.0,
                "signatures":           signatures_json,
                "batch_transfer_tx_hex":bitcoin_signatures.transfer_tx.0,
            }
        });

        tracing::debug!("Request body: {body:#?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "finalizecheckpointpsbt request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            if code == SIGNATURES_MISSING {
                return Err(anyhow::Error::msg(SignaturesMissing(message.to_owned())));
            }
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let already_held = &data["result"]["already_held"];
        if already_held
            .as_array()
            .is_some_and(|txids| !txids.is_empty())
        {
            tracing::info!("transactions already held by the Bitcoin L1 node: {already_held}");
        }

        let current_height = self.chain_head_height().await?;

        tracing::info!("checkpoint submitted on btc at height: {current_height:}");
        Ok(current_height)
    }

    async fn last_bottom_up_checkpoint_height(
        &self,
        subnet_id: &SubnetID,
    ) -> anyhow::Result<ChainEpoch> {
        self.checkpoint_height_recorded_at(subnet_id, None).await
    }

    async fn checkpoints_missing_batch_transfer(
        &self,
        subnet_id: &SubnetID,
    ) -> anyhow::Result<Vec<ChainEpoch>> {
        let result = self
            .rpc_call(
                "getcheckpointsmissingbatchtransfer",
                json!({ "subnet_id": subnet_id.to_string() }),
            )
            .await?;
        Ok(serde_json::from_value(result)?)
    }

    async fn checkpoint_period(&self, subnet_id: &SubnetID) -> anyhow::Result<ChainEpoch> {
        tracing::info!("getting checkpoint period on btc with params: {subnet_id:?}");
        let genesis_info = self.get_genesis_info(subnet_id).await?;
        Ok(genesis_info.bottom_up_checkpoint_period as ChainEpoch)
    }

    async fn checkpoint_bundle_at(
        &self,
        height: ChainEpoch,
    ) -> Result<Option<BottomUpCheckpointBundle>> {
        tracing::info!("getting checkpoint bundle on bitcoin at height: {height:}");
        anyhow::bail!("not supported on btc, it is not meant to be a child subnet")
    }
    /// Queries the signature quorum reached events at target height.
    async fn quorum_reached_events(&self, _height: ChainEpoch) -> Result<Vec<QuorumReachedEvent>> {
        tracing::info!("getting quorum reached events on bitcoin at height: {_height:}");
        anyhow::bail!("not supported on btc, it is not meant to be a child subnet")
    }
    /// Get the current epoch in the current subnet
    async fn current_epoch(&self) -> Result<ChainEpoch> {
        tracing::info!("getting current epoch on bitcoin");
        anyhow::bail!("not supported on btc, it is not meant to be a child subnet")
    }
}

/// The subnet address of an x-only key: the Ethereum address of its even-parity key.
fn eth_address_of_x_only_key(key: &[u8]) -> Result<EthAddress> {
    let mut compressed = Vec::with_capacity(33);
    compressed.push(0x02);
    compressed.extend_from_slice(key);
    let pubkey = libsecp256k1::PublicKey::parse_slice(
        &compressed,
        Some(libsecp256k1::PublicKeyFormat::Compressed),
    )
    .map_err(|_| anyhow!("Invalid x-only public key"))?;
    let hash = ethers::utils::keccak256(&pubkey.serialize()[1..]);
    Ok(EthAddress::from_slice(&hash[12..]))
}

impl BtcSubnetManager {
    /// The subnet height of the last checkpoint that the monitor recorded at `bitcoin_height`,
    /// or at its last processed Bitcoin height for `None`. 0 if it recorded none.
    pub async fn checkpoint_height_recorded_at(
        &self,
        subnet_id: &SubnetID,
        bitcoin_height: Option<u64>,
    ) -> anyhow::Result<ChainEpoch> {
        tracing::info!(
            "getting last bottom up checkpoint height on btc with params: {subnet_id:?}"
        );

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getsubnetcheckpoint",
            "id": 1,
            "params": {
                "subnet_id": subnet_id.to_string(),
                "max_block_height": bitcoin_height,
            }
        });

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "btc getlastcheckpointheight request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let height = match data.get("result") {
            Some(v) if v.is_null() => 0,
            Some(v) => v
                .get("checkpoint_height")
                .and_then(Value::as_i64)
                .ok_or_else(|| {
                    anyhow!("No checkpoint_height found in getsubnetcheckpoint response")
                })?,
            None => return Err(anyhow!("No result found")),
        };

        Ok(height as ChainEpoch)
    }
}

/// The params of the `gencheckpointpsbt` request for the checkpoint, with the slash pre-signatures
/// it carries: per output, its posted signatures in posting order. `fee_rate` is `r_h` in sat/vB.
#[allow(clippy::too_many_arguments)]
fn gen_checkpoint_psbt_params(
    subnet_id: &SubnetID,
    checkpoint: BottomUpCheckpoint,
    slash_signatures: Vec<ipc_api::eots::SlashPreSignature>,
    parent_finality: u64,
    previous_parent_finality: Option<u64>,
    fee_rate: u32,
    earlier_checkpoints: Vec<(u64, ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum)>,
) -> Result<Value> {
    // One entry per output with its posted signatures, in posting order
    let mut entries: std::collections::BTreeMap<(String, u32), Vec<String>> =
        std::collections::BTreeMap::new();
    for s in slash_signatures {
        entries
            .entry((s.txid, s.vout))
            .or_default()
            .push(hex::encode(s.signature));
    }
    let slash_entries = entries
        .into_iter()
        .map(|((txid, vout), signatures)| {
            json!({ "txid": txid, "vout": vout, "signatures": signatures })
        })
        .collect::<Vec<_>>();

    // collect all withdrawals, transfers, and ERC token data from the checkpoint msgs
    let mut releases = Vec::new();
    let mut transfers = Vec::new();
    let mut token_registrations = Vec::new();
    let mut token_supply_adjustments = Vec::new();
    let mut token_transfers = Vec::new();

    // A message that cannot be converted is left out of the checkpoint.
    for msg in checkpoint.msgs {
        let (nonce, kind) = (msg.nonce, msg.kind.clone());
        let converted = (|| -> anyhow::Result<()> {
            match msg.kind {
                ipc_api::cross::IpcMsgKind::Transfer => {
                    let mut destination_subnet = msg.to.subnet()?;
                    //TODO(btc): The following is because the contracts do not return the correct network type
                    destination_subnet.root_network_type = NetworkType::Btc;
                    let amount = ipc_api::token_amount_to_satoshi(msg.value.clone())?;
                    let to = msg.to.raw_addr()?;
                    if destination_subnet.is_root() {
                        releases.push(json!({
                            "amount": amount,
                            "address": ipc_api::address::bitcoin_address_from_fvm_address(&to)?,
                        }));
                    } else {
                        let user = ipc_api::address::to_eth_address(&to)?
                            .ok_or_else(|| anyhow!("not an Ethereum address: {to}"))?;
                        transfers.push(json!({
                            "amount": amount,
                            "destination_subnet_id": destination_subnet.to_string(),
                            "subnet_user_address": user,
                        }));
                    }
                }
                ipc_api::cross::IpcMsgKind::Call => {
                    tracing::info!("ignoring call messages: unsupported on bitcoin")
                }
                //TODO(btc): add receipt handling
                ipc_api::cross::IpcMsgKind::Receipt => {}
                ipc_api::cross::IpcMsgKind::ErcTransfer => {
                    let (home_subnet, home_token, amount) =
                        abi_decode_erc_transfer_msg(&msg.message)?;
                    let mut destination_subnet = msg.to.subnet()?;
                    destination_subnet.root_network_type = NetworkType::Btc;
                    let mut home_subnet_btc = home_subnet;
                    home_subnet_btc.root_network_type = NetworkType::Btc;
                    let recipient = ipc_api::address::to_eth_address(&msg.to.raw_addr()?)?
                        .ok_or_else(|| anyhow!("ErcTransfer recipient must be an eth address"))?;
                    token_transfers.push(json!({
                        "home_subnet_id": home_subnet_btc.to_string(),
                        "home_token_address": format!("{:?}", home_token),
                        "amount": amount.to_string(),
                        "destination_subnet_id": destination_subnet.to_string(),
                        "recipient": format!("{:?}", recipient),
                    }));
                }
                ipc_api::cross::IpcMsgKind::ErcRegistration => {
                    let (_home_subnet, home_token, name, symbol, decimals, initial_supply) =
                        abi_decode_erc_registration_msg(&msg.message)?;
                    // home_subnet_id is NOT in the bitcoin-ipc struct —
                    // derived from the checkpoint's OP_RETURN subnet ID.
                    token_registrations.push(json!({
                        "home_token_address": format!("{:?}", home_token),
                        "name": name,
                        "symbol": symbol,
                        "decimals": decimals,
                        "initial_supply": initial_supply.to_string(),
                    }));
                }
                ipc_api::cross::IpcMsgKind::ErcSupplyDelta => {
                    let (home_token, delta) = abi_decode_erc_supply_delta_msg(&msg.message)?;
                    token_supply_adjustments.push(json!({
                        "home_token_address": format!("{:?}", home_token),
                        "delta": delta.to_string(),
                    }));
                }
            }
            Ok(())
        })();
        if let Err(e) = converted {
            tracing::warn!(
                nonce,
                "leaving out a {kind:?} message that cannot be converted: {e:#}"
            );
        }
    }

    Ok(json!({
        // TODO(btc): should we get the subnet_id from the checkpoint?
        "subnet_id":            subnet_id.to_string(),
        "checkpoint_hash":      hex::encode(checkpoint.block_hash),
        "checkpoint_height":    checkpoint.block_height,
        "next_committee_configuration_number": checkpoint.next_configuration_number,
        "slash_pre_signature_count": checkpoint.slash_pre_signature_count,
        "withdrawals":          releases,
        "transfers":            transfers,
        "token_registrations":  token_registrations,
        "token_supply_adjustments": token_supply_adjustments,
        "token_transfers":      token_transfers,
        "slash_pre_signatures": slash_entries,
        "parent_finality_height": parent_finality,
        "previous_parent_finality_height": previous_parent_finality,
        "fee_rate":             fee_rate,
        "earlier_checkpoints":  earlier_checkpoints
            .into_iter()
            .map(|(height, posted)| json!({
                "checkpoint_height": height,
                "unsigned_psbt_base64": posted.unsigned_psbt.0,
                "signatures": chunked_signatures(posted.signatures),
            }))
            .collect::<Vec<_>>(),
    }))
}

/// Each signer's 64-byte signatures, one per input, in hex, split from the posted concatenation.
fn chunked_signatures(signatures: Vec<BitcoinSignature>) -> Vec<Vec<String>> {
    signatures
        .iter()
        .map(|concatenated| {
            concatenated
                .chunks(libsecp256k1::util::SIGNATURE_SIZE)
                .map(hex::encode)
                .collect()
        })
        .collect()
}

#[async_trait]
impl TopDownFinalityQuery for BtcSubnetManager {
    /// Returns the genesis epoch that the subnet is created in parent network
    async fn genesis_epoch(&self, subnet_id: &SubnetID) -> Result<ChainEpoch> {
        tracing::info!("getting genesis epoch on btc for: {subnet_id}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getgenesisinfo",
            "id": 1,
            "params": {
                "subnet_id": subnet_id.to_string(),
            }
        });
        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "btc getgenesisinfo request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let result = data
            .get("result")
            .ok_or_else(|| anyhow!("No result found"))?;

        tracing::debug!("btc manager get genesis epoch result: {result:#?}");

        result
            .get("genesis_block_height")
            .and_then(Value::as_i64)
            .ok_or(anyhow!("Invalid bootstrap_block_height"))
    }
    /// Returns the chain head height
    async fn chain_head_height(&self) -> Result<ChainEpoch> {
        tracing::info!("getting chain head height on btc");
        let body = json!({
            "jsonrpc": "2.0",
            "method": "getconfirmedcount",
            "id": 1,
        });
        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "getconfirmedcount request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let height = data
            .get("result")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("Field result not found"))?;

        Ok(height as ChainEpoch)
    }

    /// Returns the list of top down messages
    async fn get_top_down_msgs(
        &self,
        subnet_id: &SubnetID,
        epoch: ChainEpoch,
    ) -> Result<TopDownQueryPayload<Vec<IpcEnvelope>>> {
        tracing::info!("getting top down messages for subnet: {subnet_id:} at height: {epoch:}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getrootnetmessages",
            "id": 1,
            "params": {
                "subnet_id":        subnet_id.to_string(),
                "block_height":     epoch,
            }
        });
        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "getrootnetmessages request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let mut messages: Vec<IpcEnvelope> = vec![];
        let mut prev_block_hash: Option<H256> = None;

        let results = data
            .get("result")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("Field result not found"))?;
        for result in results {
            // parse block_hash (common to all kinds)
            let block_hash = result
                .get("block_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Field block_hash not found in result"))?;
            let block_hash = H256::from_str(block_hash)?;
            if prev_block_hash.is_some() && prev_block_hash != Some(block_hash) {
                return Err(anyhow!("Block hash mismatch in result"));
            }
            prev_block_hash = Some(block_hash);

            // parse nonce (common to all kinds)
            let nonce = result
                .get("nonce")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("Field nonce not found in result"))?;

            let btc_root_addr = Address::new_delegated(BTC_NAMESPACE, &[0; 20])?;
            let from_root =
                IPCAddress::new(&SubnetID::new_root(subnet_id.root_id()), &btc_root_addr)?;

            let envelope = match result.get("kind").and_then(Value::as_str) {
                Some("fund") => {
                    let msg = result
                        .get("msg")
                        .ok_or_else(|| anyhow!("Field msg not found in fund result"))?;

                    let target_subnet_id = msg
                        .get("subnet_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Field subnet_id not found in fund result"))?;
                    let target_subnet_id = SubnetID::from_str(target_subnet_id)?;

                    let value = msg
                        .get("amount")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| anyhow!("Field amount not found in fund result"))?;

                    let target_address = msg
                        .get("address")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Field address not found in fund result"))?;
                    let eth_addr = ethers::types::Address::from_str(target_address)?;
                    let target_address = ethers_address_to_fil_address(&eth_addr)?;

                    IpcEnvelope {
                        kind: IpcMsgKind::Transfer,
                        to: IPCAddress::new(&target_subnet_id, &target_address)?,
                        value: token_amount_from_satoshi(value),
                        from: from_root,
                        message: vec![],
                        nonce,
                    }
                }
                Some("erc_registration") => {
                    // ErcRegistration JSON structure (from bitcoin-ipc RootnetMessage):
                    // { "kind": "erc_registration", "home_subnet_id": "...",
                    //   "registration": { "home_token_address": "0x...", "name": "...", "symbol": "...", "decimals": N },
                    //   "block_height": N, "block_hash": "...", "nonce": N, "txid": "..." }
                    // Note: no "msg" wrapper and no "subnet_id" — the destination is the subnet we queried for.

                    let home_subnet_id = result
                        .get("home_subnet_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            anyhow!("Field home_subnet_id not found in erc_registration result")
                        })?;
                    let home_subnet_id = SubnetID::from_str(home_subnet_id)?;

                    let registration = result.get("registration").ok_or_else(|| {
                        anyhow!("Field registration not found in erc_registration result")
                    })?;

                    let home_token = registration
                        .get("home_token_address")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            anyhow!("Field home_token_address not found in registration")
                        })?;
                    let home_token = ethers::types::Address::from_str(home_token)?;

                    let name = registration
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Field name not found in registration"))?;

                    let symbol = registration
                        .get("symbol")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Field symbol not found in registration"))?;

                    let decimals = registration
                        .get("decimals")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| anyhow!("Field decimals not found in registration"))?
                        as u8;

                    let initial_supply = registration
                        .get("initial_supply")
                        .and_then(Value::as_str)
                        .unwrap_or("0");
                    let initial_supply =
                        ethers::types::U256::from_dec_str(initial_supply).unwrap_or_default();

                    let message = abi_encode_erc_registration_msg(
                        &home_subnet_id,
                        home_token,
                        name,
                        symbol,
                        decimals,
                        initial_supply,
                    )?;

                    // Destination is the subnet we queried for (subnet_id parameter).
                    // The recipient address must be EAM-namespaced (namespace=10), not BTC-
                    // namespaced (namespace=20), because CrossMsgHelper.execute() in the
                    // gateway calls extractEvmAddress() unconditionally before dispatching by
                    // kind, and extractEvmAddress() rejects anything that isn't EAM-delegated.
                    // ErcRegistration has no real recipient (the metadata is written to a
                    // gateway-global mapping), so we use the EAM-namespaced zero address —
                    // it parses cleanly and is never read by _executeErcRegistration.
                    let zero_recipient =
                        ethers_address_to_fil_address(&ethers::types::Address::zero())?;
                    IpcEnvelope {
                        kind: IpcMsgKind::ErcRegistration,
                        to: IPCAddress::new(subnet_id, &zero_recipient)?,
                        from: from_root,
                        value: TokenAmount::zero(),
                        message,
                        nonce,
                    }
                }
                Some("erc_transfer") => {
                    // ErcTransfer JSON structure (from bitcoin-ipc RootnetMessage):
                    // { "kind": "erc_transfer",
                    //   "msg": { "home_subnet_id": "...", "home_token_address": "0x...",
                    //            "amount": [0,0,...,3,232], "destination_subnet_id": "...", "recipient": "0x..." },
                    //   "block_height": N, "block_hash": "...", "nonce": N, "txid": "..." }
                    let msg = result
                        .get("msg")
                        .ok_or_else(|| anyhow!("Field msg not found in erc_transfer result"))?;

                    let home_subnet_id = msg
                        .get("home_subnet_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            anyhow!("Field home_subnet_id not found in erc_transfer msg")
                        })?;
                    let home_subnet_id = SubnetID::from_str(home_subnet_id)?;

                    let home_token = msg
                        .get("home_token_address")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            anyhow!("Field home_token_address not found in erc_transfer msg")
                        })?;
                    let home_token = ethers::types::Address::from_str(home_token)?;

                    // amount is serialized as a hex string by alloy_primitives::U256 (e.g. "0x3e8")
                    let amount_str =
                        msg.get("amount").and_then(Value::as_str).ok_or_else(|| {
                            anyhow!("Field amount not found or not string in erc_transfer msg")
                        })?;
                    let amount = ethers::types::U256::from_str_radix(
                        amount_str.strip_prefix("0x").unwrap_or(amount_str),
                        16,
                    )
                    .map_err(|e| anyhow!("Failed to parse amount '{}': {}", amount_str, e))?;

                    let recipient = msg
                        .get("recipient")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Field recipient not found in erc_transfer msg"))?;
                    let recipient_eth = ethers::types::Address::from_str(recipient)?;
                    let recipient_fil = ethers_address_to_fil_address(&recipient_eth)?;

                    let message = abi_encode_erc_transfer_msg(&home_subnet_id, home_token, amount)?;

                    // Destination is the subnet we queried for
                    IpcEnvelope {
                        kind: IpcMsgKind::ErcTransfer,
                        to: IPCAddress::new(subnet_id, &recipient_fil)?,
                        from: from_root,
                        value: TokenAmount::zero(),
                        message,
                        nonce,
                    }
                }
                Some(unknown) => {
                    return Err(anyhow!(
                        "Unknown kind in getrootnetmessages result: {}",
                        unknown
                    ))
                }
                None => return Err(anyhow!("Field kind not found in result")),
            };
            messages.push(envelope);
        }

        let block_hash = match prev_block_hash {
            Some(h) => h.0.to_vec(),
            None => self.get_block_hash(epoch).await?.block_hash,
        };

        Ok(TopDownQueryPayload {
            value: messages,
            block_hash,
        })
    }
    /// Get the block hash
    async fn get_block_hash(&self, height: ChainEpoch) -> Result<GetBlockHashResult> {
        let block_hash_current = self.get_block_hash_inner(height).await?;
        let block_hash_parent = self.get_block_hash_inner(height - 1).await?;

        Ok(GetBlockHashResult {
            block_hash: block_hash_current.0.to_vec(),
            parent_block_hash: block_hash_parent.0.to_vec(),
        })
    }

    /// Get the validator change set from start to end block.
    async fn get_validator_changeset(
        &self,
        subnet_id: &SubnetID,
        epoch: ChainEpoch,
    ) -> Result<TopDownQueryPayload<Vec<StakingChangeRequest>>> {
        tracing::info!("getting validator changeset for subnet: {subnet_id:} at height: {epoch:}");

        let body = json!({
            "jsonrpc": "2.0",
            "method": "getstakechanges",
            "id": 1,
            "params": {
                "subnet_id":        subnet_id.to_string(),
                "block_height":     epoch,
            }
        });
        tracing::trace!("Request body: {body:?}");

        let resp = self
            .client
            .post(self.rpc_url.clone())
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "getstakechanges request failed with status: {}",
                resp.status()
            ));
        }

        let data = resp.json::<Value>().await?;

        if let Some(err_obj) = data.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Unknown error");
            let error_data = err_obj
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(anyhow!(
                "JSON-RPC error: code={}, message={}, details={}",
                code,
                message,
                error_data
            ));
        }

        let mut changes: Vec<StakingChangeRequest> = vec![];
        let mut prev_block_hash: Option<H256> = None;

        let results = data
            .get("result")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("Field result not found"))?;
        for result in results {
            // parse configuration_number
            let configuration_number =
                result
                    .get("configuration_number")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| anyhow!("Field configuration_number not found in result"))?;

            // parse validator address
            let validator_address = result
                .get("validator_subnet_address")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Field validator_subnet_address not found in result"))?;
            let validator_address = ethers::types::Address::from_str(validator_address)?;
            let validator_address = ethers_address_to_fil_address(&validator_address)?;

            let change_details = result
                .get("change")
                .ok_or_else(|| anyhow!("Field change not found in result"))?;

            let change = if change_details.get("join").is_some() {
                let pubkey = change_details
                    .get("join")
                    .and_then(|join_params| join_params.get("pubkey"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("Field pubkey could not be found or parsed"))?;
                let pubkey_bytes =
                    hex::decode(pubkey).map_err(|_| anyhow!("Invalid hex in pubkey"))?;
                if pubkey_bytes.len() != 33 {
                    return Err(anyhow!(
                        "Invalid pubkey length, the RPC method should return 33 bytes"
                    ));
                }
                let secp_pubkey = libsecp256k1::PublicKey::parse_slice(
                    &pubkey_bytes,
                    Some(libsecp256k1::PublicKeyFormat::Compressed),
                )
                .map_err(|_| anyhow!("Invalid secp256k1 public key"))?;

                StakingChange {
                    op: StakingOperation::SetMetadata,
                    payload: secp_pubkey.serialize().to_vec(),
                    validator: validator_address,
                }
            } else if change_details.get("deposit").is_some() {
                let amount = change_details
                    .get("deposit")
                    .and_then(|deposit_params| deposit_params.get("amount"))
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow!("Field amount could not be found or parsed"))?;

                // TODO check overflow
                let amount = amount * ipc_api::SATOSHI_TO_ATTO;
                // let amount = token_amount_from_satoshi(amount);

                StakingChange {
                    op: StakingOperation::Deposit,
                    payload: ethers::abi::encode(&[ethers::abi::Token::Uint(
                        ethereum_types::U256::from(amount),
                    )]),
                    validator: validator_address,
                }
            } else if change_details.get("withdraw").is_some() {
                let amount = change_details
                    .get("withdraw")
                    .and_then(|params| params.get("amount"))
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow!("Field amount could not be found or parsed"))?;

                // TODO check overflow
                let amount = amount * ipc_api::SATOSHI_TO_ATTO;
                // let amount = token_amount_from_satoshi(amount);

                StakingChange {
                    op: StakingOperation::Withdraw,
                    payload: ethers::abi::encode(&[ethers::abi::Token::Uint(
                        ethereum_types::U256::from(amount),
                    )]),
                    validator: validator_address,
                }
            } else {
                return Err(anyhow!("Unknown operation in change"));
            };

            // parse block_hash
            let block_hash = result
                .get("block_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Field block_hash not found in result"))?;
            let block_hash = H256::from_str(block_hash)?;
            if prev_block_hash.is_some() && prev_block_hash != Some(block_hash) {
                return Err(anyhow!("Block hash mismatch in result"));
            }
            prev_block_hash = Some(block_hash);

            let change_request = StakingChangeRequest {
                configuration_number: configuration_number as u64,
                change,
            };
            tracing::debug!(
                "Received new change request. configuration_number: {configuration_number}, operation: {:?}, validator: {:?}, payload: {:?}",
                change_request.change.op,
                change_request.change.validator.to_string(),
                hex::encode(change_request.change.payload.clone()),
            );
            changes.push(change_request);
        }

        let block_hash = match prev_block_hash {
            Some(h) => h.0.to_vec(),
            None => self.get_block_hash(epoch).await?.block_hash,
        };

        Ok(TopDownQueryPayload {
            value: changes,
            block_hash,
        })
    }
    /// Returns the latest parent finality committed in a child subnet
    async fn latest_parent_finality(&self) -> Result<ChainEpoch> {
        tracing::info!("getting latest parent finality");
        unimplemented!("latest_parent_finality is not expected to be called on an L1 subnet")
    }
}

#[async_trait]
impl ValidatorRewarder for BtcSubnetManager {
    /// Query validator claims, indexed by checkpoint height, to batch claim rewards.
    async fn query_reward_claims(
        &self,
        validator_addr: &Address,
        from_checkpoint: ChainEpoch,
        to_checkpoint: ChainEpoch,
    ) -> Result<Vec<(u64, ValidatorClaim)>> {
        tracing::info!("querying reward claims for={validator_addr:?} from={from_checkpoint:?} to={to_checkpoint:?}");
        todo!()
    }

    /// Query validator rewards in the current subnet, without obtaining proofs.
    async fn query_validator_rewards(
        &self,
        validator_addr: &Address,
        from_checkpoint: ChainEpoch,
        to_checkpoint: ChainEpoch,
    ) -> Result<Vec<(u64, ValidatorData)>> {
        tracing::info!("querying validator rewards for={validator_addr:?} from={from_checkpoint:?} to={to_checkpoint:?}");
        todo!()
    }

    /// Claim validator rewards in a batch for the specified subnet.
    async fn batch_subnet_claim(
        &self,
        _submitter: &Address,
        reward_claim_subnet: &SubnetID,
        reward_origin_subnet: &SubnetID,
        _claims: Vec<(u64, ValidatorClaim)>,
    ) -> Result<()> {
        tracing::info!(
            "batch claim rewards for={reward_claim_subnet:?} from={reward_origin_subnet:?}"
        );
        todo!()
    }
}

fn get_validators_from_response(
    committee: &[Value],
    is_current_committee: bool,
) -> Result<Vec<(Address, ValidatorInfo)>> {
    let validators = committee
        .iter()
        .filter_map(|v| {
            let subnet_address = v.get("subnet_address")?.as_str()?;
            let addr = ethers::types::Address::from_str(subnet_address).ok()?;
            let addr = ethers_address_to_fil_address(&addr).ok()?;

            let collateral = v.get("collateral")?.as_u64()?;
            let weight = token_amount_from_satoshi(collateral);

            let v = ValidatorInfo {
                staking: ValidatorStakingInfo {
                    confirmed_collateral: weight.clone(),
                    total_collateral: weight,
                    metadata: Vec::new(),
                },
                is_active: is_current_committee,
                is_waiting: !is_current_committee,
            };

            Some((addr, v))
        })
        .collect();

    Ok(validators)
}

fn subnet_id_to_abi_token(subnet: &SubnetID) -> anyhow::Result<ethers::abi::Token> {
    use ipc_api::evm::subnet_id_to_evm_addresses;
    let route = subnet_id_to_evm_addresses(subnet)?
        .into_iter()
        .map(ethers::abi::Token::Address)
        .collect();
    Ok(ethers::abi::Token::Tuple(vec![
        ethers::abi::Token::Uint(ethers::types::U256::from(subnet.root_id())),
        ethers::abi::Token::Array(route),
    ]))
}

fn abi_encode_erc_transfer_msg(
    home_subnet: &SubnetID,
    home_token: ethers::types::Address,
    amount: ethers::types::U256,
) -> anyhow::Result<Vec<u8>> {
    let subnet_tok = subnet_id_to_abi_token(home_subnet)?;
    Ok(ethers::abi::encode(&[
        subnet_tok,
        ethers::abi::Token::Address(home_token),
        ethers::abi::Token::Uint(amount),
    ]))
}

fn abi_encode_erc_registration_msg(
    home_subnet: &SubnetID,
    home_token: ethers::types::Address,
    name: &str,
    symbol: &str,
    decimals: u8,
    initial_supply: ethers::types::U256,
) -> anyhow::Result<Vec<u8>> {
    let subnet_tok = subnet_id_to_abi_token(home_subnet)?;
    Ok(ethers::abi::encode(&[
        subnet_tok,
        ethers::abi::Token::Address(home_token),
        ethers::abi::Token::String(name.to_string()),
        ethers::abi::Token::String(symbol.to_string()),
        ethers::abi::Token::Uint(ethers::types::U256::from(decimals)),
        ethers::abi::Token::Uint(initial_supply),
    ]))
}

/// Inverse of `subnet_id_to_abi_token`: reconstructs a SubnetID from ABI-decoded tokens.
fn abi_token_to_subnet_id(
    root: ethers::types::U256,
    route: Vec<ethers::abi::Token>,
) -> anyhow::Result<SubnetID> {
    let children = route
        .into_iter()
        .map(|tok| {
            let addr = tok
                .into_address()
                .ok_or_else(|| anyhow!("expected address in subnet route"))?;
            ipc_api::ethers_address_to_fil_address(&addr)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(SubnetID::new(root.as_u64(), children))
}

/// Decode abi.encode(homeSubnet, homeToken, amount) — inverse of `abi_encode_erc_transfer_msg`.
fn abi_decode_erc_transfer_msg(
    data: &[u8],
) -> anyhow::Result<(SubnetID, ethers::types::Address, ethers::types::U256)> {
    use ethers::abi::{decode, ParamType};
    let tokens = decode(
        &[
            ParamType::Tuple(vec![
                ParamType::Uint(256),
                ParamType::Array(Box::new(ParamType::Address)),
            ]),
            ParamType::Address,
            ParamType::Uint(256),
        ],
        data,
    )?;
    let subnet_tuple = tokens[0]
        .clone()
        .into_tuple()
        .ok_or_else(|| anyhow!("expected tuple for subnet"))?;
    let root = subnet_tuple[0]
        .clone()
        .into_uint()
        .ok_or_else(|| anyhow!("expected uint for root"))?;
    let route = subnet_tuple[1]
        .clone()
        .into_array()
        .ok_or_else(|| anyhow!("expected array for route"))?;
    let subnet = abi_token_to_subnet_id(root, route)?;
    let home_token = tokens[1]
        .clone()
        .into_address()
        .ok_or_else(|| anyhow!("expected address for home_token"))?;
    let amount = tokens[2]
        .clone()
        .into_uint()
        .ok_or_else(|| anyhow!("expected uint for amount"))?;
    Ok((subnet, home_token, amount))
}

/// Decode abi.encode(homeSubnet, homeToken, name, symbol, decimals, initialSupply).
fn abi_decode_erc_registration_msg(
    data: &[u8],
) -> anyhow::Result<(
    SubnetID,
    ethers::types::Address,
    String,
    String,
    u8,
    ethers::types::U256,
)> {
    use ethers::abi::{decode, ParamType};
    let tokens = decode(
        &[
            ParamType::Tuple(vec![
                ParamType::Uint(256),
                ParamType::Array(Box::new(ParamType::Address)),
            ]),
            ParamType::Address,
            ParamType::String,
            ParamType::String,
            ParamType::Uint(8),
            ParamType::Uint(256),
        ],
        data,
    )?;
    let subnet_tuple = tokens[0]
        .clone()
        .into_tuple()
        .ok_or_else(|| anyhow!("expected tuple for subnet"))?;
    let root = subnet_tuple[0]
        .clone()
        .into_uint()
        .ok_or_else(|| anyhow!("expected uint for root"))?;
    let route = subnet_tuple[1]
        .clone()
        .into_array()
        .ok_or_else(|| anyhow!("expected array for route"))?;
    let subnet = abi_token_to_subnet_id(root, route)?;
    let home_token = tokens[1]
        .clone()
        .into_address()
        .ok_or_else(|| anyhow!("expected address"))?;
    let name = tokens[2]
        .clone()
        .into_string()
        .ok_or_else(|| anyhow!("expected string for name"))?;
    let symbol = tokens[3]
        .clone()
        .into_string()
        .ok_or_else(|| anyhow!("expected string for symbol"))?;
    let decimals = tokens[4]
        .clone()
        .into_uint()
        .ok_or_else(|| anyhow!("expected uint for decimals"))?
        .as_u32() as u8;
    let initial_supply = tokens[5]
        .clone()
        .into_uint()
        .ok_or_else(|| anyhow!("expected uint for initial_supply"))?;
    Ok((subnet, home_token, name, symbol, decimals, initial_supply))
}

/// Decode abi.encode(homeToken, delta) for ErcSupplyDelta messages.
fn abi_decode_erc_supply_delta_msg(
    data: &[u8],
) -> anyhow::Result<(ethers::types::Address, ethers::types::I256)> {
    use ethers::abi::{decode, ParamType};
    let tokens = decode(&[ParamType::Address, ParamType::Int(256)], data)?;
    let home_token = tokens[0]
        .clone()
        .into_address()
        .ok_or_else(|| anyhow!("expected address for home_token"))?;
    let delta = tokens[1]
        .clone()
        .into_int()
        .ok_or_else(|| anyhow!("expected int for delta"))?;
    Ok((home_token, ethers::types::I256::from_raw(delta)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn test_subnet_id() -> SubnetID {
        // The EVM ABI roundtrip helpers require child addresses to be EAM-delegated
        // (f410f…) with a 20-byte subaddress; ID addresses are rejected.
        let child = fvm_shared::address::Address::new_delegated(10, &[0u8; 20]).unwrap();
        SubnetID::new(4, vec![child])
    }

    /// A checkpoint at subnet height 30 that carries `slash_pre_signature_count` slash
    /// pre-signatures.
    pub(crate) fn checkpoint_at_30(slash_pre_signature_count: u64) -> BottomUpCheckpoint {
        use ipc_api::checkpoint::consensus::{AggregatedStats, CompressedSummary};
        BottomUpCheckpoint {
            subnet_id: test_subnet_id(),
            block_height: 30,
            block_hash: vec![1; 32],
            next_configuration_number: 0,
            slash_pre_signature_count,
            msgs: vec![],
            activity_rollup: ipc_api::checkpoint::CompressedActivityRollup {
                consensus: CompressedSummary {
                    stats: AggregatedStats {
                        total_active_validators: 0,
                        total_num_blocks_committed: 0,
                    },
                    data_root_commitment: vec![],
                },
            },
        }
    }

    #[test]
    fn gen_checkpoint_psbt_params_hold_the_slash_pre_signatures_per_output() {
        let checkpoint = checkpoint_at_30(3);
        let txid = "ab".repeat(32);
        let posted = |vout, byte| ipc_api::eots::SlashPreSignature {
            txid: txid.clone(),
            vout,
            signature: vec![byte; 64],
        };
        let slash_signatures = vec![posted(1, 2), posted(0, 1), posted(1, 3)];
        let params = gen_checkpoint_psbt_params(
            &test_subnet_id(),
            checkpoint,
            slash_signatures,
            1090,
            Some(1089),
            2,
            vec![],
        )
        .unwrap();
        assert_eq!(params["slash_pre_signature_count"], 3);
        // One entry per output, its signatures in posting order
        assert_eq!(
            params["slash_pre_signatures"],
            json!([
                { "txid": txid, "vout": 0, "signatures": [hex::encode([1; 64])] },
                { "txid": txid, "vout": 1, "signatures": [hex::encode([2; 64]), hex::encode([3; 64])] },
            ])
        );
    }

    fn envelope(
        kind: IpcMsgKind,
        subnet: &SubnetID,
        to: &Address,
        message: Vec<u8>,
        nonce: u64,
    ) -> IpcEnvelope {
        let value = match kind {
            IpcMsgKind::Transfer => ipc_api::token_amount_from_satoshi(1000u64),
            _ => TokenAmount::from_atto(0),
        };
        IpcEnvelope {
            kind,
            to: IPCAddress::new(subnet, to).unwrap(),
            value,
            from: IPCAddress::new(&test_subnet_id(), &Address::new_id(100)).unwrap(),
            message,
            nonce,
        }
    }

    fn transfer(subnet: &SubnetID, to: &Address, nonce: u64) -> IpcEnvelope {
        envelope(IpcMsgKind::Transfer, subnet, to, vec![], nonce)
    }

    #[test]
    fn gen_checkpoint_psbt_params_leave_out_withdrawals_and_transfers_that_cannot_be_converted() {
        let root = SubnetID::new_root(4);
        let bitcoin_address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let btc = ipc_api::address::fvm_address_from_bitcoin_address(bitcoin_address).unwrap();
        let evm = Address::new_delegated(10, &[7u8; 20]).unwrap();
        let eam = Address::new_id(10);

        let mut checkpoint = checkpoint_at_30(0);
        checkpoint.msgs = vec![
            transfer(&root, &btc, 0),
            transfer(&root, &evm, 1),
            transfer(&test_subnet_id(), &evm, 2),
            transfer(&test_subnet_id(), &btc, 3),
            transfer(&test_subnet_id(), &eam, 4),
        ];
        let params = gen_checkpoint_psbt_params(
            &test_subnet_id(),
            checkpoint,
            vec![],
            1090,
            Some(1089),
            2,
            vec![],
        )
        .unwrap();

        assert_eq!(
            params["withdrawals"],
            json!([{ "amount": 1000, "address": bitcoin_address }])
        );
        let mut destination = test_subnet_id();
        destination.root_network_type = NetworkType::Btc;
        assert_eq!(
            params["transfers"],
            json!([{
                "amount": 1000,
                "destination_subnet_id": destination.to_string(),
                "subnet_user_address": format!("{:?}", ethers::types::H160::from([7u8; 20])),
            }])
        );
    }

    #[test]
    fn gen_checkpoint_psbt_params_keep_the_header_of_a_checkpoint_whose_entries_all_cannot_be_converted(
    ) {
        let mut checkpoint = checkpoint_at_30(0);
        checkpoint.next_configuration_number = 7;
        checkpoint.msgs = vec![
            transfer(&SubnetID::new_root(4), &Address::new_id(10), 0),
            transfer(&test_subnet_id(), &Address::new_id(10), 1),
        ];
        let params = gen_checkpoint_psbt_params(
            &test_subnet_id(),
            checkpoint,
            vec![],
            1090,
            Some(1089),
            2,
            vec![],
        )
        .unwrap();
        assert_eq!(params["checkpoint_height"], 30);
        assert_eq!(params["checkpoint_hash"], hex::encode([1; 32]));
        assert_eq!(params["next_committee_configuration_number"], 7);
        for field in [
            "withdrawals",
            "transfers",
            "token_registrations",
            "token_supply_adjustments",
            "token_transfers",
        ] {
            assert!(params[field].as_array().unwrap().is_empty(), "{field}");
        }
    }

    #[test]
    fn gen_checkpoint_psbt_params_leave_out_an_erc20_record_that_cannot_be_decoded() {
        let subnet = test_subnet_id();
        let recipient = Address::new_delegated(10, &[2; 20]).unwrap();
        let bitcoin_address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let btc = ipc_api::address::fvm_address_from_bitcoin_address(bitcoin_address).unwrap();
        let home_token = EthAddress::from([3; 20]);
        let registration =
            abi_encode_erc_registration_msg(&subnet, home_token, "Token", "TOK", 18, 100.into())
                .unwrap();
        let erc_transfer = abi_encode_erc_transfer_msg(&subnet, home_token, 7.into()).unwrap();
        let adjustment = ethers::abi::encode(&[
            ethers::abi::Token::Address(home_token),
            ethers::abi::Token::Int(5.into()),
        ]);
        for (kind, field, valid) in [
            (
                IpcMsgKind::ErcRegistration,
                "token_registrations",
                registration,
            ),
            (
                IpcMsgKind::ErcSupplyDelta,
                "token_supply_adjustments",
                adjustment,
            ),
            (IpcMsgKind::ErcTransfer, "token_transfers", erc_transfer),
        ] {
            let mut checkpoint = checkpoint_at_30(0);
            checkpoint.msgs = vec![
                envelope(kind.clone(), &subnet, &recipient, valid.clone(), 1),
                envelope(kind.clone(), &subnet, &recipient, vec![0xff], 2),
                envelope(kind, &subnet, &recipient, valid, 3),
                transfer(&SubnetID::new_root(4), &btc, 4),
            ];
            let result = gen_checkpoint_psbt_params(
                &subnet,
                checkpoint,
                vec![],
                1090,
                Some(1089),
                2,
                vec![],
            );
            assert!(result.is_ok(), "{field}: {result:?}");
            let params = result.unwrap();
            assert_eq!(params[field].as_array().unwrap().len(), 2, "{field}");
            assert_eq!(
                params["withdrawals"].as_array().unwrap().len(),
                1,
                "{field}"
            );
        }
    }

    #[test]
    fn gen_checkpoint_psbt_params_hold_the_parent_finalities() {
        // The first checkpoint has no previous checkpoint
        for (p_h, previous) in [
            (1090, Some(1089)),
            (999, None),
            (1150, Some(1099)),
            (1150, Some(1100)),
        ] {
            let params = gen_checkpoint_psbt_params(
                &test_subnet_id(),
                checkpoint_at_30(0),
                vec![],
                p_h,
                previous,
                2,
                vec![],
            )
            .unwrap();
            assert_eq!(params["parent_finality_height"], p_h);
            assert_eq!(params["previous_parent_finality_height"], json!(previous));
        }
    }

    #[test]
    fn test_abi_decode_erc_transfer_msg_roundtrip() {
        let subnet = test_subnet_id();
        let token = ethers::types::Address::random();
        let amount = ethers::types::U256::from(1_000_000u64);

        let encoded = abi_encode_erc_transfer_msg(&subnet, token, amount).unwrap();
        let (decoded_subnet, decoded_token, decoded_amount) =
            abi_decode_erc_transfer_msg(&encoded).unwrap();

        assert_eq!(decoded_subnet.root_id(), subnet.root_id());
        assert_eq!(decoded_subnet.children().len(), subnet.children().len());
        assert_eq!(decoded_token, token);
        assert_eq!(decoded_amount, amount);
    }

    #[test]
    fn test_abi_decode_erc_registration_msg_roundtrip() {
        let subnet = test_subnet_id();
        let token = ethers::types::Address::random();
        let name = "TestToken";
        let symbol = "TT";
        let decimals = 18u8;
        let initial_supply = ethers::types::U256::from(1_000_000_000u64);

        let encoded =
            abi_encode_erc_registration_msg(&subnet, token, name, symbol, decimals, initial_supply)
                .unwrap();
        let (
            decoded_subnet,
            decoded_token,
            decoded_name,
            decoded_symbol,
            decoded_decimals,
            decoded_supply,
        ) = abi_decode_erc_registration_msg(&encoded).unwrap();

        assert_eq!(decoded_subnet.root_id(), subnet.root_id());
        assert_eq!(decoded_token, token);
        assert_eq!(decoded_name, name);
        assert_eq!(decoded_symbol, symbol);
        assert_eq!(decoded_decimals, decimals);
        assert_eq!(decoded_supply, initial_supply);
    }

    #[test]
    fn test_abi_decode_erc_supply_delta_msg_positive() {
        let token = ethers::types::Address::random();
        let delta = ethers::types::I256::from(500);
        let encoded = ethers::abi::encode(&[
            ethers::abi::Token::Address(token),
            ethers::abi::Token::Int(delta.into_raw()),
        ]);
        let (decoded_token, decoded_delta) = abi_decode_erc_supply_delta_msg(&encoded).unwrap();
        assert_eq!(decoded_token, token);
        assert_eq!(decoded_delta, delta);
    }

    #[test]
    fn test_abi_decode_erc_supply_delta_msg_negative() {
        let token = ethers::types::Address::random();
        let delta = ethers::types::I256::from(-300);
        let encoded = ethers::abi::encode(&[
            ethers::abi::Token::Address(token),
            ethers::abi::Token::Int(delta.into_raw()),
        ]);
        let (decoded_token, decoded_delta) = abi_decode_erc_supply_delta_msg(&encoded).unwrap();
        assert_eq!(decoded_token, token);
        assert_eq!(decoded_delta, delta);
    }

    #[test]
    fn test_abi_decode_erc_supply_delta_msg_zero() {
        let token = ethers::types::Address::random();
        let delta = ethers::types::I256::zero();
        let encoded = ethers::abi::encode(&[
            ethers::abi::Token::Address(token),
            ethers::abi::Token::Int(delta.into_raw()),
        ]);
        let (decoded_token, decoded_delta) = abi_decode_erc_supply_delta_msg(&encoded).unwrap();
        assert_eq!(decoded_token, token);
        assert_eq!(decoded_delta, delta);
    }

    #[test]
    fn test_abi_token_to_subnet_id_roundtrip() {
        let subnet = test_subnet_id();
        let token = subnet_id_to_abi_token(&subnet).unwrap();
        let tuple = token.into_tuple().unwrap();
        let root = tuple[0].clone().into_uint().unwrap();
        let route = tuple[1].clone().into_array().unwrap();
        let decoded = abi_token_to_subnet_id(root, route).unwrap();

        assert_eq!(decoded.root_id(), subnet.root_id());
        assert_eq!(decoded.children().len(), subnet.children().len());
    }

    /// The requests a provider mock received, but `getconfirmedcount`, each with the time it
    /// arrived.
    pub(crate) type Requests = std::sync::Arc<std::sync::Mutex<Vec<(std::time::Instant, Value)>>>;

    /// A manager whose provider answers `getconfirmedcount` with 7, and every other method with
    /// the error of a monitor that has not processed the Bitcoin height for its first `behind`
    /// calls, then with `answer`. Also returns the requests of those calls.
    pub(crate) fn provider_mock(behind: usize, answer: Value) -> (BtcSubnetManager, Requests) {
        slow_provider_mock(behind, answer, std::time::Duration::ZERO)
    }

    /// `provider_mock` whose provider answers each request after `delay`.
    fn slow_provider_mock(
        behind: usize,
        answer: Value,
        delay: std::time::Duration,
    ) -> (BtcSubnetManager, Requests) {
        answering_provider_mock(behind, move |_| answer.clone(), delay)
    }

    /// `provider_mock` whose provider answers each request with `answer` of the request, after
    /// `delay`.
    pub(crate) fn answering_provider_mock(
        behind: usize,
        answer: impl Fn(&Value) -> Value + Clone + Send + Sync + 'static,
        delay: std::time::Duration,
    ) -> (BtcSubnetManager, Requests) {
        let requests = Requests::default();
        let recorded = requests.clone();
        let handler = move |axum::Json(request): axum::Json<Value>| {
            let call = if request["method"] == "getconfirmedcount" {
                None
            } else {
                let mut recorded = recorded.lock().unwrap();
                recorded.push((std::time::Instant::now(), request.clone()));
                Some(recorded.len() - 1)
            };
            let reply = match call {
                None => json!({"jsonrpc": "2.0", "id": 1, "result": 7}),
                Some(call) if call < behind => json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {
                        "code": -32004,
                        "message": "the monitor has not processed Bitcoin height 100 yet: last processed 99"
                    }
                }),
                Some(_) => answer(&request),
            };
            async move {
                tokio::time::sleep(delay).await;
                axum::Json(reply)
            }
        };
        let app = axum::Router::new().route("/", axum::routing::post(handler));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(
            axum::Server::from_tcp(listener)
                .unwrap()
                .serve(app.into_make_service()),
        );
        let subnet = Subnet {
            id: test_subnet_id(),
            config: SubnetConfig::Btc(crate::config::subnet::BTCSubnet {
                provider_http: url.parse().unwrap(),
                provider_timeout: None,
                auth_token: None,
            }),
        };
        (BtcSubnetManager::new(&subnet).unwrap(), requests)
    }

    fn calls(requests: &Requests) -> usize {
        requests.lock().unwrap().len()
    }

    /// The requests came about one second apart.
    fn assert_once_a_second(requests: &Requests, method: &str) {
        let requests = requests.lock().unwrap();
        for pair in requests.windows(2) {
            let interval = pair[1].0.duration_since(pair[0].0);
            assert!(
                (std::time::Duration::from_secs(1)..std::time::Duration::from_millis(1_250))
                    .contains(&interval),
                "{method}: {interval:?}"
            );
        }
    }

    fn exit_answer() -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "result": {"txid": "ab", "amount": 5, "address": "bcrt1q"}})
    }

    #[tokio::test]
    async fn transactions_are_retried_while_the_monitor_is_behind() {
        // Every provider method that sends a Bitcoin transaction
        let methods = [
            "createsubnet",
            "joinsubnet",
            "fundsubnet",
            "stakecollateral",
            "unstakecollateral",
            "unstakeue",
            "killsubnet",
        ];
        futures_util::future::join_all(methods.map(|method| async move {
            let (manager, requests) =
                provider_mock(2, json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
            let params = json!({"request_marker": method});
            manager.rpc_call(method, params.clone()).await.unwrap();
            assert_eq!(calls(&requests), 3, "{method}");
            assert_once_a_second(&requests, method);
            for (_, request) in requests.lock().unwrap().iter() {
                assert_eq!(request["method"], method);
                assert_eq!(request["params"], params);
            }
        }))
        .await;

        let (manager, joins) = provider_mock(
            2,
            json!({"jsonrpc": "2.0", "id": 1, "result": {"join_txid": "ab"}}),
        );
        let join = BtcJoinParams {
            subnet_id: test_subnet_id(),
            public_key: "02".repeat(32),
            collateral: TokenAmount::from_whole(1),
            ip: "192.0.2.1:8080".to_string(),
            backup_address: "bcrt1q".to_string(),
            epochs: Some(2),
            eots_nonces: None,
            fee: BtcFee::default(),
        };
        let (manager_exit, exits) = provider_mock(2, exit_answer());
        let (manager_fund, deposits) = provider_mock(
            2,
            json!({"jsonrpc": "2.0", "id": 1, "result": {"txid": "ab"}}),
        );
        let deposit = BtcFundParams {
            subnet_id: test_subnet_id(),
            dst_address: Address::new_delegated(10, &[7u8; 20]).unwrap(),
            amount: TokenAmount::from_whole(1),
            fee: BtcFee::default(),
        };
        let (joined, exited, funded) = tokio::join!(
            manager.join_subnet(JoinParams::Btc(join)),
            manager_exit.unstake_ue(test_subnet_id(), BtcFee::default()),
            manager_fund.fund(FundParams::Btc(deposit)),
        );
        assert_eq!(joined.unwrap(), 7);
        assert_eq!(calls(&joins), 3);
        assert_eq!(exited.unwrap().amount, 5);
        assert_eq!(calls(&exits), 3);
        assert_eq!(funded.unwrap(), 7);
        assert_eq!(calls(&deposits), 3);
    }

    /// In real time: the deadline cuts a request in flight, which a paused clock skips to.
    #[tokio::test]
    async fn a_transaction_is_retried_until_thirty_seconds_after_its_first_request() {
        use std::time::Duration;
        // (refusals before the answer, delay of each answer)
        let cases = [
            (29, Duration::ZERO),
            (usize::MAX, Duration::ZERO),
            (usize::MAX, Duration::from_secs(7)),
        ];
        let start = tokio::time::Instant::now();
        let outcomes = futures_util::future::join_all(cases.map(|(behind, delay)| async move {
            let (manager, requests) = slow_provider_mock(behind, exit_answer(), delay);
            let result = manager
                .unstake_ue(test_subnet_id(), BtcFee::default())
                .await;
            (behind, delay, result, start.elapsed(), requests)
        }))
        .await;

        for (behind, delay, result, elapsed, requests) in outcomes {
            let case = format!("{behind} refusals, answers after {delay:?}");
            let first = requests.lock().unwrap()[0].0;
            let last = requests.lock().unwrap().last().unwrap().0;
            if delay.is_zero() {
                assert_once_a_second(&requests, &case);
            }
            if behind < usize::MAX {
                // The 30th request, just before 30 seconds, is answered
                assert_eq!(result.unwrap().amount, 5, "{case}");
                assert_eq!(calls(&requests), 30, "{case}");
                let span = last.duration_since(first);
                assert!(
                    (Duration::from_secs(29)..Duration::from_secs(30)).contains(&span),
                    "{case}: {span:?}"
                );
                continue;
            }
            let error = result.unwrap_err();
            assert!(error.to_string().contains("code=-32004"), "{case}: {error}");
            assert!(elapsed >= Duration::from_secs(30), "{case}: {elapsed:?}");
            assert!(elapsed < Duration::from_secs(31), "{case}: {elapsed:?}");
            if delay.is_zero() {
                // The first call and one retry a second
                assert!((30..=31).contains(&calls(&requests)), "{case}");
                assert!(
                    last.duration_since(first) < Duration::from_millis(30_250),
                    "{case}"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn other_errors_and_other_methods_are_not_retried() {
        let (manager, exits) = provider_mock(
            0,
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "refused"}}),
        );
        let error = manager
            .unstake_ue(test_subnet_id(), BtcFee::default())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("code=-32602"), "{error}");
        assert_eq!(calls(&exits), 1);

        for method in [
            "gencheckpointpsbt",
            "getsubnetcheckpoint",
            "geteotsrecords",
            "getblockcount",
        ] {
            let (manager, queries) = provider_mock(usize::MAX, exit_answer());
            let error = manager.rpc_call(method, json!({})).await.unwrap_err();
            assert!(error.to_string().contains("code=-32004"), "{error}");
            assert_eq!(calls(&queries), 1, "{method}");
        }
    }

    #[tokio::test]
    async fn transactions_carry_the_fee_rate_and_the_confirmation_when_given() {
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "subnet_id": test_subnet_id().to_string(),
            "join_txid": "ab",
            "txid": "ab",
            "amount": 5,
            "address": "bcrt1q",
        }});
        for fee in [
            BtcFee::default(),
            BtcFee {
                fee_rate: Some(101),
                confirm: false,
            },
            BtcFee {
                fee_rate: None,
                confirm: true,
            },
            BtcFee {
                fee_rate: Some(5),
                confirm: true,
            },
            BtcFee {
                fee_rate: Some(u64::MAX),
                confirm: true,
            },
        ] {
            let (manager, requests) = provider_mock(0, answer.clone());
            let construct = BtcConstructParams {
                parent: SubnetID::new(4, vec![]),
                min_validator_stake: TokenAmount::from_whole(1),
                power_unit_exponent: 0,
                min_validators: 1,
                bottomup_check_period: 10,
                active_validators_limit: 10,
                min_cross_msg_fee: TokenAmount::zero(),
                validator_whitelist: vec![],
                epoch_length: 10,
                min_timeout: 1,
                max_timeout: 10,
                min_deposit: TokenAmount::zero(),
                kill_vote_period: 10,
                kill_delay_period: 1,
                fee,
            };
            let join = |epochs| BtcJoinParams {
                subnet_id: test_subnet_id(),
                public_key: "02".repeat(32),
                collateral: TokenAmount::from_whole(1),
                ip: "192.0.2.1:8080".to_string(),
                backup_address: "bcrt1q".to_string(),
                epochs,
                eots_nonces: None,
                fee,
            };
            let deposit = BtcFundParams {
                subnet_id: test_subnet_id(),
                dst_address: Address::new_delegated(10, &[7u8; 20]).unwrap(),
                amount: TokenAmount::from_whole(1),
                fee,
            };
            manager
                .create_subnet(None, ConstructParams::Btc(construct))
                .await
                .unwrap();
            manager
                .join_subnet(JoinParams::Btc(join(None)))
                .await
                .unwrap();
            manager
                .join_subnet(JoinParams::Btc(join(Some(2))))
                .await
                .unwrap();
            manager.stake(JoinParams::Btc(join(None))).await.unwrap();
            manager.fund(FundParams::Btc(deposit)).await.unwrap();
            manager.unstake_ue(test_subnet_id(), fee).await.unwrap();

            assert_eq!(calls(&requests), 6);
            for (_, request) in requests.lock().unwrap().iter() {
                let params = &request["params"];
                let method = &request["method"];
                assert_eq!(
                    params.get("fee_rate"),
                    fee.fee_rate.map(|r| json!(r)).as_ref(),
                    "{method}"
                );
                assert_eq!(
                    params.get("confirm"),
                    fee.confirm.then_some(json!(true)).as_ref(),
                    "{method}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_high_fee_or_a_join_near_the_cutoff_gives_the_fee_rate_of_the_error() {
        for (message, fee_rate, condition) in [
            (
                "needs the confirmation: fee 0.00024 BTC at 120 sat/vB, fee rate above 100 sat/vB",
                120,
                "fee rate above 100 sat/vB",
            ),
            (
                "needs the confirmation: the join transaction may be included after the cutoff",
                177,
                "join near the cutoff",
            ),
        ] {
            let (manager, requests) = provider_mock(
                0,
                json!({"jsonrpc": "2.0", "id": 1, "error": {
                    "code": -32006,
                    "message": message,
                    "data": {"fee": 24000, "fee_rate": fee_rate, "conditions": [condition]},
                }}),
            );
            let error = manager
                .unstake_ue(test_subnet_id(), BtcFee::default())
                .await
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<NeedsConfirmation>().unwrap().fee_rate,
                fee_rate
            );
            assert!(
                error
                    .to_string()
                    .contains(&format!("JSON-RPC error: code=-32006, message={message}")),
                "{error}"
            );
            assert_eq!(calls(&requests), 1);
        }
    }

    #[test]
    fn gen_checkpoint_psbt_params_hold_the_fee_rate() {
        for rate in [1, 9, u32::MAX] {
            let params = gen_checkpoint_psbt_params(
                &test_subnet_id(),
                checkpoint_at_30(0),
                vec![],
                7,
                None,
                rate,
                vec![],
            )
            .unwrap();
            assert_eq!(params["fee_rate"], rate);
        }
    }

    #[test]
    fn gen_checkpoint_psbt_params_hold_the_earlier_checkpoints_in_subnet_height_order() {
        let posted = |psbt: &str, signatures: Vec<Vec<u8>>| {
            ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum {
                unsigned_psbt: ipc_api::checkpoint::UnsignedPsbt(psbt.to_owned()),
                signatures,
                transfer_tx: ipc_api::checkpoint::BitcoinTx(String::new()),
            }
        };
        let earlier = vec![
            (10, posted("cHNidP8x", vec![vec![1u8; 128], vec![2u8; 64]])),
            (20, posted("", vec![])),
        ];
        let params = gen_checkpoint_psbt_params(
            &test_subnet_id(),
            checkpoint_at_30(0),
            vec![],
            7,
            None,
            9,
            earlier,
        )
        .unwrap();
        assert_eq!(
            params["earlier_checkpoints"],
            json!([
                {
                    "checkpoint_height": 10,
                    "unsigned_psbt_base64": "cHNidP8x",
                    "signatures": [
                        [hex::encode([1u8; 64]), hex::encode([1u8; 64])],
                        [hex::encode([2u8; 64])],
                    ],
                },
                {"checkpoint_height": 20, "unsigned_psbt_base64": "", "signatures": []},
            ])
        );
        let none = gen_checkpoint_psbt_params(
            &test_subnet_id(),
            checkpoint_at_30(0),
            vec![],
            7,
            None,
            9,
            vec![],
        )
        .unwrap();
        assert_eq!(none["earlier_checkpoints"], json!([]));
    }

    #[tokio::test]
    async fn the_fee_estimate_is_the_provider_answer() {
        let (manager, requests) =
            provider_mock(0, json!({"jsonrpc": "2.0", "id": 1, "result": 12}));
        assert_eq!(manager.fee_estimate().await.unwrap(), 12);
        assert_eq!(requests.lock().unwrap()[0].1["method"], "getfeeestimate");
    }
}
