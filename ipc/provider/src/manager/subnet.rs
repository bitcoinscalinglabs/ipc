// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT

use anyhow::Result;
use async_trait::async_trait;
use ethers::types::Address as EthAddress;
use fvm_shared::clock::ChainEpoch;
use fvm_shared::{address::Address, econ::TokenAmount};
use ipc_actors_abis::subnet_actor_activity_facet::ValidatorClaim;
use ipc_api::checkpoint::{
    consensus::ValidatorData, BottomUpCheckpoint, BottomUpCheckpointBundle, QuorumReachedEvent,
    Signature,
};
use ipc_api::cross::IpcEnvelope;
use ipc_api::staking::{StakingChangeRequest, ValidatorInfo};
use ipc_api::subnet::{
    Asset, ConstructParams, FundParams, JoinParams, KillSubnetParams, PermissionMode,
    PreFundParams, RewardParams,
};
use ipc_api::subnet_id::SubnetID;
use ipc_api::validator::Validator;
use std::any::Any;
use std::collections::{BTreeMap, HashMap};

use crate::lotus::message::ipc::SubnetInfo;

/// Metadata of a bridgeable ERC20 token, as stored on a subnet's gateway.
/// Returned by `SubnetManager::get_token_metadata`.
#[derive(Debug, Clone, Default)]
pub struct TokenMetadata {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
}

/// Trait to interact with a subnet and handle its lifecycle.
#[async_trait]
pub trait SubnetManager:
    Send + Sync + TopDownFinalityQuery + BottomUpCheckpointRelayer + ValidatorRewarder + Any
{
    /// Deploys a new subnet actor on the `parent` subnet and with the
    /// configuration passed in `ConstructParams`.
    /// The result of the function is the ID of the subnet child from which the final
    /// subnet ID can be inferred.
    async fn create_subnet(
        &self,
        from: Option<Address>,
        params: ConstructParams,
    ) -> Result<Address>;

    /// Performs the call to join a subnet from a wallet address and staking an amount
    /// of collateral. This function, as well as all of the ones on this trait, can infer
    /// the specific subnet and actors on which to perform the relevant calls from the
    /// SubnetID given as an argument.
    async fn join_subnet(&self, params: JoinParams) -> Result<ChainEpoch>;

    /// Adds some initial balance to an address before a child subnet bootstraps to make
    /// it available in the subnet at genesis.
    async fn pre_fund(&self, params: PreFundParams) -> Result<()>;

    /// Releases initial funds from an address for a subnet that has not yet been bootstrapped
    async fn pre_release(&self, subnet: SubnetID, from: Address, amount: TokenAmount)
        -> Result<()>;

    /// Allows validators that have already joined the subnet to stake more collateral
    /// and increase their power in the subnet.
    async fn stake(&self, params: JoinParams) -> Result<()>;

    /// Allows validators that have already joined the subnet to unstake collateral
    /// and reduce their power in the subnet.
    async fn unstake(&self, params: JoinParams) -> Result<()>;

    /// Submits the exit transaction of this validator's matured collaterals. Bitcoin parents only.
    async fn unstake_ue(
        &self,
        subnet: SubnetID,
        _fee: ipc_api::subnet::BtcFee,
    ) -> Result<ExitTransaction> {
        Err(anyhow::anyhow!(
            "unstake-ue is not supported on this parent network (subnet {subnet})"
        ))
    }

    /// Gives the provider the validator key of `subnet` in the file `path` and returns its public
    /// key. Bitcoin parents only.
    async fn import_validator_key(
        &self,
        subnet: SubnetID,
        _path: &std::path::Path,
    ) -> Result<String> {
        Err(anyhow::anyhow!(
            "a validator key import is not supported on this parent network (subnet {subnet})"
        ))
    }

    /// Gives the provider the EOTS key of `subnet` in the file `path` and its nonce seed in the
    /// file `nonce_seed_path`, and returns `pk_eots`. Bitcoin parents only.
    async fn import_eots_key(
        &self,
        subnet: SubnetID,
        _path: &std::path::Path,
        _nonce_seed_path: &std::path::Path,
    ) -> Result<String> {
        Err(anyhow::anyhow!(
            "an EOTS key import is not supported on this parent network (subnet {subnet})"
        ))
    }

    /// Sends a request to leave a subnet from a wallet address.
    async fn leave_subnet(&self, subnet: SubnetID, from: Address) -> Result<()>;

    /// Sends a signal to kill a subnet
    async fn kill_subnet(&self, params: KillSubnetParams) -> Result<()>;

    /// Lists all the registered children in a gateway.
    async fn list_child_subnets(
        &self,
        gateway_addr: Address,
    ) -> Result<HashMap<SubnetID, SubnetInfo>>;

    /// Claims any collateral that may be available to claim by validators that
    /// have left the subnet.
    async fn claim_collateral(&self, subnet: SubnetID, from: Address) -> Result<()>;

    /// Fund injects new funds from an account of the parent chain to a subnet.
    /// Returns the epoch that the fund is executed in the parent.
    async fn fund(&self, params: FundParams) -> Result<ChainEpoch>;

    /// Sends funds to a specified subnet receiver using ERC20 tokens.
    /// This function locks the amount of ERC20 tokens into custody and then mints the supply in the specified subnet.
    /// It checks if the subnet's supply strategy is ERC20 and if not, the operation is reverted.
    /// It allows for free injection of funds into a subnet and is protected against reentrancy.
    ///
    /// # Arguments
    ///
    /// * `subnetId` - The ID of the subnet where the funds will be sent to.
    /// * `from`     - The funding address.
    /// * `to`       - The funded address.
    /// * `amount`   - The amount of ERC20 tokens to be sent.
    async fn fund_with_token(
        &self,
        subnet: SubnetID,
        from: Address,
        to: Address,
        amount: TokenAmount,
    ) -> Result<ChainEpoch>;

    /// Grants an allowance to the `from` address to withdraw up to `amount` of tokens from the contract at `token_address`.
    /// This function sets up an approval, allowing the `from` address to later transfer or utilize the tokens from the specified ERC20 token contract.
    /// The primary use case is to enable subsequent contract interactions that require an upfront allowance,
    /// such as depositing tokens into a contract that requires an allowance check.
    ///
    /// The operation ensures that the caller has the necessary authority and token balance before setting the allowance.
    /// It is crucial for enabling controlled access to the token funds without transferring the ownership.
    /// Note that calling this function multiple times can overwrite the existing allowance with the new value.
    ///
    /// # Arguments
    ///
    /// * `from`         - The address granting the approval.
    /// * `token_address`- The contract address of the ERC20 token for which the approval is being granted.
    /// * `amount`       - The maximum amount of tokens `from` is allowing to be used.
    ///
    /// # Returns
    ///
    /// * `Result<()>`   - An empty result indicating success or an error on failure, encapsulating any issues encountered during the approval process.
    async fn approve_token(
        &self,
        subnet: SubnetID,
        from: Address,
        amount: TokenAmount,
    ) -> Result<ChainEpoch>;

    /// Release creates a new check message to release funds in parent chain
    /// Returns the epoch that the released is executed in the child.
    async fn release(
        &self,
        gateway_addr: Option<Address>,
        from: Address,
        to: Address,
        amount: TokenAmount,
    ) -> Result<ChainEpoch>;

    /// Transfer creates a new message to transfer funds in a subnet
    /// Returns the epoch that the transfer is executed in the child.
    async fn transfer(
        &self,
        gateway_addr: Option<Address>,
        from: Address,
        to: Address,
        amount: TokenAmount,
        dst_subnet: SubnetID,
    ) -> Result<ChainEpoch>;

    /// Initiate a cross-subnet ERC20 transfer. `local_token` is either a plain ERC20 (locked in
    /// gateway) or a WrappedToken (burned). The gateway resolves home subnet and home token via ERC165.
    async fn transfer_erc_token(
        &self,
        gateway_addr: Option<Address>,
        from: Address,
        to: Address,
        local_token: Address,
        amount: TokenAmount,
        dst_subnet: SubnetID,
    ) -> Result<ChainEpoch>;

    /// Returns the WrappedToken address on this subnet for the given (homeSubnet, homeToken) pair.
    /// Returns address(0) if not yet deployed.
    async fn get_wrapped_token(
        &self,
        gateway_addr: Option<Address>,
        home_subnet: SubnetID,
        home_token: Address,
    ) -> Result<Address>;

    /// Returns the stored TokenMetadata on this subnet for the given (homeSubnet, homeToken) pair.
    /// Empty fields indicate the metadata has not been recorded yet.
    async fn get_token_metadata(
        &self,
        gateway_addr: Option<Address>,
        home_subnet: SubnetID,
        home_token: Address,
    ) -> Result<TokenMetadata>;

    /// Propagate a cross-net message forward. For `postbox_msg_key`, we are using bytes because different
    /// runtime have different representations. For FVM, it should be `CID` as bytes. For EVM, it is
    /// `bytes32`.
    async fn propagate(
        &self,
        subnet: SubnetID,
        gateway_addr: Address,
        from: Address,
        postbox_msg_key: Vec<u8>,
    ) -> Result<()>;

    /// Send value between two addresses in a subnet
    async fn send_value(&self, from: Address, to: Address, amount: TokenAmount) -> Result<()>;

    /// Get the balance of an address
    async fn wallet_balance(&self, address: &Address) -> Result<TokenAmount>;

    /// Get chainID for the network.
    /// Returning as a `String` because the maximum value for an EVM
    /// networks is a `U256` that wouldn't fit in an integer type.
    async fn get_chain_id(&self) -> Result<String>;

    /// Get commit sha for deployed contracts
    async fn get_commit_sha(&self) -> Result<[u8; 32]>;

    /// Gets the subnet supply source
    async fn get_subnet_supply_source(&self, subnet: &SubnetID) -> Result<Asset>;

    /// Gets the subnet collateral source
    async fn get_subnet_collateral_source(&self, subnet: &SubnetID) -> Result<Asset>;

    /// Gets the genesis information required to bootstrap a child subnet
    async fn get_genesis_info(&self, subnet: &SubnetID) -> Result<SubnetGenesisInfo>;

    /// Advertises the endpoint of a bootstrap node for the subnet.
    async fn add_bootstrap(
        &self,
        subnet: &SubnetID,
        from: &Address,
        endpoint: String,
    ) -> Result<()>;

    /// Lists the bootstrap nodes of a subnet
    async fn list_bootstrap_nodes(&self, subnet: &SubnetID) -> Result<Vec<String>>;

    /// Get the validator information
    async fn get_validator_info(
        &self,
        subnet: &SubnetID,
        validator: &Address,
    ) -> Result<ValidatorInfo>;

    /// Lists all the validators
    async fn list_validators(&self, subnet: &SubnetID) -> Result<Vec<(Address, ValidatorInfo)>>;

    async fn set_federated_power(
        &self,
        from: &Address,
        subnet: &SubnetID,
        validators: &[Address],
        public_keys: &[Vec<u8>],
        federated_power: &[u128],
    ) -> Result<ChainEpoch>;

    /// This function asks the parent subnet (bitcoin) to generate the required transaction for the given `checkpoint` and `subnet_id`.
    /// It is only required when the parent subnet is bitcoin.
    /// `parent_finality` is `P_h` of the checkpoint, `previous_parent_finality` is `P_{h'}` of the
    /// previous checkpoint, `None` for the first checkpoint. `fee_rate` is the checkpoint's fee
    /// rate `r_h` in sat/vB. `earlier_checkpoints` holds, in subnet height order, the subnet
    /// height of every earlier checkpoint that the monitor has not recorded at `P_h`, with its
    /// checkpoint transaction and Bitcoin signatures as posted to the subnet.
    #[allow(clippy::too_many_arguments)]
    async fn get_checkpoint_transaction(
        &self,
        subnet_id: &SubnetID,
        checkpoint: BottomUpCheckpoint,
        slash_signatures: Vec<ipc_api::eots::SlashPreSignature>,
        parent_finality: u64,
        previous_parent_finality: Option<u64>,
        fee_rate: u32,
        earlier_checkpoints: Vec<(u64, ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum)>,
    ) -> Result<ipc_api::checkpoint::BitcoinCheckpointSignature>;

    /// Fetches rewarded collaterals for a snapshot. Only supported when the parent subnet is Bitcoin.
    async fn get_rewarded_collaterals(
        &self,
        snapshot_number: u64,
    ) -> Result<GetRewardedCollateralsResponse>;

    fn as_any(&self) -> &dyn Any;
}

/// Response from the getrewardedcollaterals RPC.
#[derive(Debug, Clone)]
pub struct GetRewardedCollateralsResponse {
    /// (validator eth address, collateral amount in sats)
    pub collaterals: Vec<(EthAddress, u64)>,
    pub total_rewarded_collateral: u64,
    pub snapshot: u64,
}

/// The exit transaction `unstake_ue` submitted.
#[derive(Debug, Clone)]
pub struct ExitTransaction {
    pub txid: String,
    /// The collateral spent, in sats
    pub amount: u64,
    /// The backup address it pays, minus the fee
    pub address: String,
}

#[derive(Debug)]
pub struct SubnetGenesisInfo {
    pub bottom_up_checkpoint_period: u64,
    /// `p` of a Bitcoin parent: one unit of power is `10^p` satoshis
    pub power_unit_exponent: Option<u8>,
    pub majority_percentage: u8,
    pub active_validators_limit: u16,
    pub min_collateral: TokenAmount,
    pub genesis_epoch: ChainEpoch,
    pub validators: Vec<Validator>,
    pub genesis_balances: BTreeMap<Address, TokenAmount>,
    pub permission_mode: PermissionMode,
    pub supply_source: Asset,
    /// Reward params for the Emission Chain. Set when the subnet was created as an emission chain on the parent.
    pub reward: Option<RewardParams>,
}

/// The generic payload that returns the block hash of the data returning block with the actual
/// data payload.
#[derive(Debug)]
pub struct TopDownQueryPayload<T> {
    pub value: T,
    pub block_hash: Vec<u8>,
}

#[derive(Default, Debug)]
pub struct GetBlockHashResult {
    pub parent_block_hash: Vec<u8>,
    pub block_hash: Vec<u8>,
}

/// Trait to interact with a subnet to query the necessary information for top down checkpoint.
#[async_trait]
pub trait TopDownFinalityQuery: Send + Sync {
    /// Returns the genesis epoch that the subnet is created in parent network
    async fn genesis_epoch(&self, subnet_id: &SubnetID) -> Result<ChainEpoch>;
    /// Returns the chain head height
    async fn chain_head_height(&self) -> Result<ChainEpoch>;
    /// Returns the list of top down messages
    /// If the parent subnet is bitcoin, the epoch denotes the block height of the bitcoin network
    async fn get_top_down_msgs(
        &self,
        subnet_id: &SubnetID,
        epoch: ChainEpoch,
    ) -> Result<TopDownQueryPayload<Vec<IpcEnvelope>>>;
    /// Get the block hash
    async fn get_block_hash(&self, height: ChainEpoch) -> Result<GetBlockHashResult>;
    /// Get the validator change set from start to end block.
    async fn get_validator_changeset(
        &self,
        subnet_id: &SubnetID,
        epoch: ChainEpoch,
    ) -> Result<TopDownQueryPayload<Vec<StakingChangeRequest>>>;
    /// Returns the latest parent finality committed in a child subnet
    async fn latest_parent_finality(&self) -> Result<ChainEpoch>;
}

/// The bottom up checkpoint manager that handles the bottom up relaying from child subnet to the parent
/// subnet.
#[async_trait]
pub trait BottomUpCheckpointRelayer: Send + Sync {
    /// Submit a checkpoint for execution.
    /// It triggers the commitment of the checkpoint and the execution of related cross-net messages.
    /// Returns the epoch that the execution is successful
    async fn submit_checkpoint(
        &self,
        submitter: &Option<Address>,
        checkpoint: BottomUpCheckpoint,
        signatures: Vec<Signature>,
        signatories: Vec<Address>,
        bitcoin_signatures: Option<ipc_api::checkpoint::BitcoinCheckpointSignatureQuorum>,
    ) -> Result<ChainEpoch>;
    /// The last confirmed/submitted checkpoint height.
    async fn last_bottom_up_checkpoint_height(&self, subnet_id: &SubnetID) -> Result<ChainEpoch>;
    /// The subnet heights, in ascending order, of the recorded checkpoints whose batch-transfer
    /// transaction is not recorded.
    async fn checkpoints_missing_batch_transfer(
        &self,
        _subnet_id: &SubnetID,
    ) -> Result<Vec<ChainEpoch>> {
        Ok(vec![])
    }
    /// Get the checkpoint period, i.e the number of blocks to submit bottom up checkpoints.
    async fn checkpoint_period(&self, subnet_id: &SubnetID) -> Result<ChainEpoch>;
    /// Get the checkpoint bundle at a specific height. If it does not exist, it will through error.
    async fn checkpoint_bundle_at(
        &self,
        height: ChainEpoch,
    ) -> Result<Option<BottomUpCheckpointBundle>>;
    /// Queries the signature quorum reached events at target height.
    async fn quorum_reached_events(&self, height: ChainEpoch) -> Result<Vec<QuorumReachedEvent>>;
    /// Get the current epoch in the current subnet
    async fn current_epoch(&self) -> Result<ChainEpoch>;

    /// The child subnet's latest final height.
    async fn finalized_epoch(&self) -> Result<ChainEpoch> {
        self.current_epoch().await
    }
}

/// The validator reward related functions, such as check reward and claim reward for mining blocks
/// in the child subnet
#[async_trait]
pub trait ValidatorRewarder: Send + Sync {
    /// Query validator claims, indexed by checkpoint height, to batch claim rewards.
    async fn query_reward_claims(
        &self,
        validator_addr: &Address,
        from_checkpoint: ChainEpoch,
        to_checkpoint: ChainEpoch,
    ) -> Result<Vec<(u64, ValidatorClaim)>>;

    /// Query validator rewards in the current subnet, without obtaining proofs.
    async fn query_validator_rewards(
        &self,
        validator: &Address,
        from_checkpoint: ChainEpoch,
        to_checkpoint: ChainEpoch,
    ) -> Result<Vec<(u64, ValidatorData)>>;

    /// Claim validator rewards in a batch for the specified subnet.
    async fn batch_subnet_claim(
        &self,
        submitter: &Address,
        reward_claim_subnet: &SubnetID,
        reward_origin_subnet: &SubnetID,
        claims: Vec<(u64, ValidatorClaim)>,
    ) -> Result<()>;
}
