// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: Apache-2.0, MIT
use anyhow::{anyhow, Context};
use ethers::types as et;

use fvm_ipld_blockstore::Blockstore;
use fvm_shared::econ::TokenAmount;
use fvm_shared::ActorID;

use fendermint_crypto::{PublicKey, SecretKey};
use fendermint_vm_actor_interface::ipc;
use fendermint_vm_actor_interface::{
    eam::EthAddress,
    init::builtin_actor_eth_addr,
    ipc::{AbiHash, ValidatorMerkleTree, GATEWAY_ACTOR_ID},
};
use fendermint_vm_genesis::{Collateral, Power, PowerScale, Validator, ValidatorKey};
use fendermint_vm_message::conv::{from_eth, from_fvm};
use fendermint_vm_message::signed::sign_secp256k1;
use fendermint_vm_topdown::IPCParentFinality;

use ipc_actors_abis::checkpointing_facet::CheckpointingFacet;
use ipc_actors_abis::gateway_erc_facet::GatewayErcFacet;
use ipc_actors_abis::gateway_getter_facet::GatewayGetterFacet;
use ipc_actors_abis::gateway_getter_facet::{self as getter, gateway_getter_facet};
use ipc_actors_abis::top_down_finality_facet::TopDownFinalityFacet;
use ipc_actors_abis::xnet_messaging_facet::XnetMessagingFacet;
use ipc_actors_abis::{checkpointing_facet, top_down_finality_facet, xnet_messaging_facet};
use ipc_api::cross::IpcEnvelope;
use ipc_api::staking::{ConfigurationNumber, StakingChangeRequest};

use super::{
    fevm::{ContractCaller, MockProvider, NoRevert},
    FvmExecState,
};
use crate::fvm::FvmApplyRet;

#[derive(Clone)]
pub struct GatewayCaller<DB> {
    addr: EthAddress,
    getter: ContractCaller<DB, GatewayGetterFacet<MockProvider>, NoRevert>,
    checkpointing: ContractCaller<
        DB,
        CheckpointingFacet<MockProvider>,
        checkpointing_facet::CheckpointingFacetErrors,
    >,
    topdown: ContractCaller<
        DB,
        TopDownFinalityFacet<MockProvider>,
        top_down_finality_facet::TopDownFinalityFacetErrors,
    >,
    xnet: ContractCaller<DB, XnetMessagingFacet<MockProvider>, NoRevert>,
    erc: ContractCaller<DB, GatewayErcFacet<MockProvider>, NoRevert>,
}

impl<DB> Default for GatewayCaller<DB> {
    fn default() -> Self {
        Self::new(GATEWAY_ACTOR_ID)
    }
}

impl<DB> GatewayCaller<DB> {
    pub fn new(actor_id: ActorID) -> Self {
        // A masked ID works for invoking the contract, but internally the EVM uses a different
        // ID and if we used this address for anything like validating that the sender is the gateway,
        // we'll face bitter disappointment. For that we have to use the delegated address we have in genesis.
        let addr = builtin_actor_eth_addr(actor_id);
        Self {
            addr,
            getter: ContractCaller::new(addr, GatewayGetterFacet::new),
            checkpointing: ContractCaller::new(addr, CheckpointingFacet::new),
            topdown: ContractCaller::new(addr, TopDownFinalityFacet::new),
            xnet: ContractCaller::new(addr, XnetMessagingFacet::new),
            erc: ContractCaller::new(addr, GatewayErcFacet::new),
        }
    }

    pub fn addr(&self) -> EthAddress {
        self.addr
    }
}

impl<DB: Blockstore + Clone> GatewayCaller<DB> {
    /// Return true if the current subnet is the root subnet.
    pub fn is_anchored(&self, state: &mut FvmExecState<DB>) -> anyhow::Result<bool> {
        self.subnet_id(state).map(|id| id.route.is_empty())
    }

    /// Return the current subnet ID.
    pub fn subnet_id(&self, state: &mut FvmExecState<DB>) -> anyhow::Result<getter::SubnetID> {
        self.getter.call(state, |c| c.get_network_name())
    }

    /// Fetch the period with which the current subnet has to submit checkpoints to its parent.
    pub fn bottom_up_check_period(&self, state: &mut FvmExecState<DB>) -> anyhow::Result<u64> {
        Ok(self
            .getter
            .call(state, |c| c.bottom_up_check_period())?
            .as_u64())
    }

    /// Fetch the bottom-up message batch enqueued for a given checkpoint height.
    pub fn bottom_up_msg_batch(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<getter::BottomUpMsgBatch> {
        let batch = self.getter.call(state, |c| {
            c.bottom_up_msg_batch(ethers::types::U256::from(height))
        })?;
        Ok(batch)
    }

    /// Supply adjustments of the checkpoint at `height`, as (token, delta) with delta positive for a
    /// mint and negative for a burn; stores the supplies read as the new baselines.
    pub fn report_supply_adjustments(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<Vec<(ethers::types::Address, ethers::types::I256)>> {
        let (tokens, deltas) = self.erc.call(state, |c| {
            c.report_supply_adjustments(et::U256::from(height))
        })?;
        Ok(tokens.into_iter().zip(deltas).collect())
    }

    /// Insert a new checkpoint at the period boundary.
    pub fn create_bottom_up_checkpoint(
        &self,
        state: &mut FvmExecState<DB>,
        checkpoint: checkpointing_facet::BottomUpCheckpoint,
        power_table: &[Validator<Power>],
        activity: checkpointing_facet::FullActivityRollup,
    ) -> anyhow::Result<FvmApplyRet> {
        // Construct a Merkle tree from the power table, which we can use to validate validator set membership
        // when the signatures are submitted in transactions for accumulation.
        let tree =
            ValidatorMerkleTree::new(power_table).context("failed to create validator tree")?;

        let total_power = power_table.iter().fold(et::U256::zero(), |p, v| {
            p.saturating_add(et::U256::from(v.power.0))
        });

        Ok(self
            .checkpointing
            .call_with_return(state, |c| {
                c.create_bottom_up_checkpoint(checkpoint, tree.root_hash().0, total_power, activity)
            })?
            .into_return())
    }

    /// Retrieve checkpoints which have not reached a quorum.
    pub fn incomplete_checkpoints(
        &self,
        state: &mut FvmExecState<DB>,
    ) -> anyhow::Result<Vec<getter::BottomUpCheckpoint>> {
        self.getter.call(state, |c| c.get_incomplete_checkpoints())
    }

    /// Retrieve checkpoint info by block height.
    pub fn checkpoint_info(
        &self,
        state: &mut FvmExecState<DB>,
        height: i64,
    ) -> anyhow::Result<getter::QuorumInfo> {
        self.getter.call(state, |c| {
            c.get_checkpoint_info(ethers::types::U256::from(height))
        })
    }

    /// Apply all pending validator changes, returning the newly adopted configuration number, or 0 if there were no changes.
    pub fn apply_validator_changes(&self, state: &mut FvmExecState<DB>) -> anyhow::Result<u64> {
        self.topdown.call(state, |c| c.apply_finality_changes())
    }

    /// The bottom-up checkpoint created at `height`, `None` where there is none.
    pub fn bottom_up_checkpoint(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<Option<getter::BottomUpCheckpoint>> {
        let checkpoint = self.getter.call(state, |c| {
            c.bottom_up_checkpoint(ethers::types::U256::from(height))
        })?;
        Ok((checkpoint.block_height.as_u64() != 0).then_some(checkpoint))
    }

    /// The subnet final height the gateway holds, 0 before the first `EotsFinality`.
    pub fn subnet_final_height(&self, state: &mut FvmExecState<DB>) -> anyhow::Result<u64> {
        Ok(self
            .getter
            .call(state, |c| c.subnet_final_height())?
            .as_u64())
    }

    /// Raises the subnet final height the gateway holds to `height`; a lower value changes nothing.
    pub fn set_subnet_final_height(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<()> {
        self.checkpointing.call(state, |c| {
            c.set_subnet_final_height(ethers::types::U256::from(height))
        })
    }

    /// Whether `signatory` has added a Bitcoin signature for the checkpoint at `height`.
    pub fn has_bitcoin_checkpoint_signature(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
        signatory: EthAddress,
    ) -> anyhow::Result<bool> {
        self.checkpointing.call(state, |c| {
            c.has_bitcoin_checkpoint_signature(ethers::types::U256::from(height), signatory.into())
        })
    }

    /// The fee rate `r_h` of the checkpoint at `height` in sat/vB, 0 while it has none, and the
    /// subnet height that recorded it.
    pub fn checkpoint_fee_rate(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<(u32, u64)> {
        let fee_rate = self
            .getter
            .call(state, |c| c.get_checkpoint_fee_rate(et::U256::from(height)))?;
        Ok((fee_rate.rate, fee_rate.recorded_at.as_u64()))
    }

    /// The power table of the configuration before the current one.
    pub fn last_power_table(
        &self,
        state: &mut FvmExecState<DB>,
    ) -> anyhow::Result<Vec<Validator<Power>>> {
        let membership = self
            .getter
            .call(state, |c| c.get_last_membership())
            .context("failed to get last membership")?;
        Ok(membership_to_power_table(&membership, state.power_scale()))
    }

    /// Get the currently active validator set.
    pub fn current_membership(
        &self,
        state: &mut FvmExecState<DB>,
    ) -> anyhow::Result<getter::Membership> {
        self.getter.call(state, |c| c.get_current_membership())
    }

    /// Get the current power table, which is the same as the membership but parsed into domain types.
    pub fn current_power_table(
        &self,
        state: &mut FvmExecState<DB>,
    ) -> anyhow::Result<(ConfigurationNumber, Vec<Validator<Power>>)> {
        let membership = self
            .current_membership(state)
            .context("failed to get current membership")?;

        let power_table = membership_to_power_table(&membership, state.power_scale());
        tracing::debug!(
            configuration_number = membership.configuration_number,
            validators_len = power_table.len(),
            "computed current power table from membership"
        );

        Ok((membership.configuration_number, power_table))
    }

    /// Construct the input parameters for adding a signature to the checkpoint.
    ///
    /// This will need to be broadcasted as a transaction.
    pub fn add_checkpoint_signature_calldata(
        &self,
        checkpoint: checkpointing_facet::BottomUpCheckpoint,
        power_table: &[Validator<Power>],
        validator: &Validator<Power>,
        secret_key: &SecretKey,
    ) -> anyhow::Result<et::Bytes> {
        debug_assert_eq!(validator.public_key.0, secret_key.public_key());

        let height = checkpoint.block_height;
        let weight = et::U256::from(validator.power.0);

        let hash = checkpoint.abi_hash();

        let signature = sign_secp256k1(secret_key, &hash);
        let signature =
            from_fvm::to_eth_signature(&signature, false).context("invalid signature")?;
        let signature = et::Bytes::from(signature.to_vec());

        let tree =
            ValidatorMerkleTree::new(power_table).context("failed to construct Merkle tree")?;

        let membership_proof = tree
            .prove(validator)
            .context("failed to construct Merkle proof")?
            .into_iter()
            .map(|p| p.into())
            .collect();

        let call = self.checkpointing.contract().add_checkpoint_signature(
            height,
            membership_proof,
            weight,
            signature,
        );

        let calldata = call
            .calldata()
            .ok_or_else(|| anyhow!("no calldata for adding signature"))?;

        Ok(calldata)
    }

    /// Calldata of the submission of the validator's fee estimate in sat/vB.
    pub fn add_fee_estimate_calldata(&self, fee_estimate: u32) -> anyhow::Result<et::Bytes> {
        let call = self.checkpointing.contract().add_fee_estimate(fee_estimate);
        call.calldata()
            .ok_or_else(|| anyhow!("no calldata for adding a fee estimate"))
    }

    pub fn add_bitcoin_checkpoint_signature_calldata(
        &self,
        checkpoint: &checkpointing_facet::BottomUpCheckpoint,
        checkpoint_psbt: ipc_api::checkpoint::BitcoinCheckpointSignature,
    ) -> anyhow::Result<et::Bytes> {
        let unsigned_psbt = checkpoint_psbt.unsigned_psbt.clone().decode()?;
        let transfer_tx = checkpoint_psbt.transfer_tx.clone().decode()?;

        tracing::debug!(
            "Encoded arguments to add_bitcoin_checkpoint_signature(): {:?}, {:?}, {:?}, {:?}",
            checkpoint.block_height,
            checkpoint_psbt.unsigned_psbt.0,
            hex::encode(checkpoint_psbt.signature.clone()),
            checkpoint_psbt.transfer_tx.0
        );

        let call = self
            .checkpointing
            .contract()
            .add_bitcoin_checkpoint_signature(
                checkpoint.block_height,
                et::Bytes::from(unsigned_psbt),
                et::Bytes::from(checkpoint_psbt.signature.clone()),
                et::Bytes::from(transfer_tx),
            );

        let calldata = call
            .calldata()
            .ok_or_else(|| anyhow!("no calldata for adding bitcoin signature"))?;

        Ok(calldata)
    }

    /// Carries with the checkpoint at `height` the outputs with a slash pre-signature posted since
    /// their last carry, each with all its slash pre-signatures, returning their number. `supply_adjustment_bytes` is the payload
    /// size of the supply adjustments that the checkpoint carries.
    pub fn carry_slash_pre_signatures(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
        supply_adjustment_bytes: usize,
    ) -> anyhow::Result<u64> {
        self.checkpointing.call(state, |c| {
            c.carry_slash_pre_signatures(
                et::U256::from(height),
                et::U256::from(supply_adjustment_bytes),
            )
        })
    }

    /// Calldata of the read of the slash pre-signatures that the checkpoint at `height` carries,
    /// decoded by `decode_slash_pre_signatures`.
    pub fn slash_pre_signatures_calldata(&self, height: u64) -> anyhow::Result<et::Bytes> {
        let call = self
            .checkpointing
            .contract()
            .get_slash_pre_signatures(et::U256::from(height));
        call.calldata()
            .ok_or_else(|| anyhow!("no calldata for reading slash pre-signatures"))
    }

    /// Calldata of the read of the checkpoint transaction posted for the checkpoint at `height`
    /// and its Bitcoin signatures, decoded by `decode_bitcoin_checkpoint_signatures`.
    pub fn bitcoin_checkpoint_signatures_calldata(&self, height: u64) -> anyhow::Result<et::Bytes> {
        let call = self
            .checkpointing
            .contract()
            .get_bitcoin_checkpoint_signatures(et::U256::from(height));
        call.calldata()
            .ok_or_else(|| anyhow!("no calldata for reading Bitcoin checkpoint signatures"))
    }

    /// Calldata of the post of a slash pre-signature, stored under the sender's address.
    pub fn add_slash_pre_signature_calldata(
        &self,
        presig: &ipc_api::eots::SlashPreSignature,
    ) -> anyhow::Result<et::Bytes> {
        let call = self.checkpointing.contract().add_slash_pre_signature(
            gateway_txid(&presig.txid)?,
            presig.vout,
            et::Bytes::from(presig.signature.clone()),
        );
        call.calldata()
            .ok_or_else(|| anyhow!("no calldata for adding a slash pre-signature"))
    }

    /// Calldata of the read of the height of the last checkpoint that carried an output's slash
    /// pre-signatures and whether `signatory` has posted one, decoded by `decode_slash_output`.
    pub fn slash_output_calldata(
        &self,
        txid: &str,
        vout: u32,
        signatory: et::Address,
    ) -> anyhow::Result<et::Bytes> {
        let call =
            self.checkpointing
                .contract()
                .get_slash_output(gateway_txid(txid)?, vout, signatory);
        call.calldata()
            .ok_or_else(|| anyhow!("no calldata for reading a slash output"))
    }

    /// Commit the parent finality to the gateway and returns the previously committed finality.
    /// None implies there is no previously committed finality.
    pub fn commit_parent_finality(
        &self,
        state: &mut FvmExecState<DB>,
        finality: IPCParentFinality,
    ) -> anyhow::Result<Option<IPCParentFinality>> {
        let evm_finality = top_down_finality_facet::ParentFinality::try_from(finality)?;

        let (has_committed, prev_finality) = self
            .topdown
            .call(state, |c| c.commit_parent_finality(evm_finality))?;

        Ok(if !has_committed {
            None
        } else {
            Some(IPCParentFinality::from(prev_finality))
        })
    }

    pub fn store_validator_changes(
        &self,
        state: &mut FvmExecState<DB>,
        changes: Vec<StakingChangeRequest>,
    ) -> anyhow::Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        tracing::debug!(changes_len = changes.len(), "storing validator changes");

        let mut change_requests = vec![];
        for c in changes {
            change_requests.push(top_down_finality_facet::StakingChangeRequest::try_from(c)?);
        }
        tracing::debug!(
            change_requests_len = change_requests.len(),
            "converted validator changes to gateway requests"
        );

        self.topdown
            .call(state, |c| c.store_validator_changes(change_requests))
    }

    /// Call this function to mint some FIL to the gateway contract
    pub fn mint_to_gateway(
        &self,
        state: &mut FvmExecState<DB>,
        value: TokenAmount,
    ) -> anyhow::Result<()> {
        let state_tree = state.state_tree_mut();
        state_tree.mutate_actor(ipc::GATEWAY_ACTOR_ID, |actor_state| {
            actor_state.balance += value;
            Ok(())
        })?;
        Ok(())
    }

    pub fn apply_cross_messages(
        &self,
        state: &mut FvmExecState<DB>,
        cross_messages: Vec<IpcEnvelope>,
    ) -> anyhow::Result<FvmApplyRet> {
        tracing::debug!("apply_cross_messages cross_messages: {:?}", cross_messages);
        let messages = cross_messages
            .into_iter()
            .map(xnet_messaging_facet::IpcEnvelope::try_from)
            .collect::<Result<Vec<_>, _>>()
            .context("failed to convert cross messages")?;
        let r = self
            .xnet
            .call_with_return(state, |c| c.apply_cross_messages(messages))?;
        let r = r.into_return();
        tracing::debug!("apply_cross_messages return: {:?}", r);
        //Each entry has a key like "t1"/"t2"/"d",
        //see tmconv::to_events for the encoding.
        for event in r.apply_ret.events.iter() {
            for entry in event.event.entries.iter() {
                tracing::debug!(
                    "apply_cross_messages event emitter={} key={:?} value=0x{}",
                    event.emitter,
                    entry.key,
                    hex::encode(entry.value.clone())
                );
            }
        }
        Ok(r)
    }

    pub fn get_latest_parent_finality(
        &self,
        state: &mut FvmExecState<DB>,
    ) -> anyhow::Result<IPCParentFinality> {
        let r = self
            .getter
            .call(state, |c| c.get_latest_parent_finality())?;
        Ok(IPCParentFinality::from(r))
    }

    /// Get the Ethereum adresses of validators who signed a checkpoint.
    pub fn checkpoint_signatories(
        &self,
        state: &mut FvmExecState<DB>,
        height: u64,
    ) -> anyhow::Result<Vec<EthAddress>> {
        let (_, _, addrs, _) = self.getter.call(state, |c| {
            c.get_checkpoint_signature_bundle(ethers::types::U256::from(height))
        })?;

        let addrs = addrs.into_iter().map(|a| a.into()).collect();

        Ok(addrs)
    }
}

/// Decodes the result of the call built by `GatewayCaller::slash_output_calldata`.
pub fn decode_slash_output(
    data: &[u8],
) -> anyhow::Result<checkpointing_facet::GetSlashOutputReturn> {
    use ethers::abi::AbiDecode;
    checkpointing_facet::GetSlashOutputReturn::decode(data)
        .context("failed to decode a slash output")
}

/// Decodes the result of the call built by
/// `GatewayCaller::bitcoin_checkpoint_signatures_calldata`.
pub fn decode_bitcoin_checkpoint_signatures(
    data: &[u8],
) -> anyhow::Result<ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum> {
    use ethers::abi::AbiDecode;
    let posted = checkpointing_facet::GetBitcoinCheckpointSignaturesReturn::decode(data)
        .context("failed to decode Bitcoin checkpoint signatures")?;
    Ok(ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum {
        unsigned_psbt: ipc_api::checkpoint::UnsignedPsbt::encode(&posted.psbt)?,
        signatures: posted.signatures.iter().map(|s| s.to_vec()).collect(),
        transfer_tx: ipc_api::checkpoint::BitcoinTx::encode(&posted.batch_transfer_tx)?,
    })
}

/// Decodes the result of the call built by `GatewayCaller::slash_pre_signatures_calldata`.
pub fn decode_slash_pre_signatures(
    data: &[u8],
) -> anyhow::Result<Vec<ipc_api::eots::SlashPreSignature>> {
    use ethers::abi::AbiDecode;
    let posted = checkpointing_facet::GetSlashPreSignaturesReturn::decode(data)
        .context("failed to decode slash pre-signatures")?;
    Ok(posted
        .signatures
        .into_iter()
        .map(|p| {
            let mut txid = p.txid;
            txid.reverse();
            ipc_api::eots::SlashPreSignature {
                txid: hex::encode(txid),
                vout: p.vout,
                signature: p.signature.to_vec(),
            }
        })
        .collect())
}

/// A txid in hex, as Bitcoin shows it, in the internal byte order that the gateway keeps.
fn gateway_txid(txid: &str) -> anyhow::Result<[u8; 32]> {
    let mut txid: [u8; 32] = hex::decode(txid)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("the txid is not 32 bytes in hex"))?;
    txid.reverse();
    Ok(txid)
}

/// Total amount of tokens to mint as a result of top-down messages arriving at the subnet.
pub fn tokens_to_mint(msgs: &[ipc_api::cross::IpcEnvelope]) -> TokenAmount {
    msgs.iter()
        .fold(TokenAmount::from_atto(0), |mut total, msg| {
            // Both fees and value are considered to enter the ciruculating supply of the subnet.
            // Fees might be distributed among subnet validators.
            total += &msg.value;
            total
        })
}

/// Total amount of tokens to burn as a result of bottom-up messages leaving the subnet.
pub fn tokens_to_burn(msgs: &[checkpointing_facet::IpcEnvelope]) -> TokenAmount {
    msgs.iter()
        .fold(TokenAmount::from_atto(0), |mut total, msg| {
            // Both fees and value were taken from the sender, and both are going up to the parent subnet:
            // https://github.com/consensus-shipyard/ipc-solidity-actors/blob/e4ec0046e2e73e2f91d7ab8ae370af2c487ce526/src/gateway/GatewayManagerFacet.sol#L143-L150
            // Fees might be distirbuted among relayers.
            total += from_eth::to_fvm_tokens(&msg.value);
            total
        })
}

/// Convert the collaterals and metadata in the membership to the public key and power expected by the system.
fn membership_to_power_table(
    m: &gateway_getter_facet::Membership,
    power_scale: PowerScale,
) -> Vec<Validator<Power>> {
    let mut pt = Vec::new();

    for v in m.validators.iter() {
        // Ignoring any metadata that isn't a public key.
        if let Ok(pk) = PublicKey::parse_slice(&v.metadata, None) {
            let c = from_eth::to_fvm_tokens(&v.weight);
            pt.push(Validator {
                public_key: ValidatorKey(pk),
                power: Collateral(c).into_power(power_scale),
            })
        }
    }

    pt
}
