// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT

/// This type definitions are borrowed from
/// https://github.com/consensus-shipyard/ipc-actors/blob/main/subnet-actor/src/types.rs
/// to ensure that they are in sync in this project.
/// However, we should either deprecate the native actors, or make
/// them use the types from this sdk directly.
use crate::subnet_id::SubnetID;
use fvm_ipld_encoding::repr::*;
use fvm_shared::{address::Address, clock::ChainEpoch, econ::TokenAmount};
use serde::{Deserialize, Serialize};

/// ID used in the builtin-actors bundle manifest
pub const MANIFEST_ID: &str = "ipc_subnet_actor";

/// Determines the permission mode for validators.
#[repr(u8)]
#[derive(
    Copy,
    Debug,
    Clone,
    Serialize_repr,
    Deserialize_repr,
    PartialEq,
    Eq,
    strum::EnumString,
    strum::VariantNames,
)]
#[strum(serialize_all = "snake_case")]
pub enum PermissionMode {
    /// Validator power is determined by the collateral staked
    Collateral,
    /// Validator power is assigned by the owner of the subnet
    Federated,
    /// Validator power is determined by the initial collateral staked and does not change anymore
    Static,
}

/// Defines a generic token of a subnet on its parent subnet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Asset {
    /// The kind of supply.
    pub kind: AssetKind,
    /// The address of the ERC20 token if that supply kind is selected.
    pub token_address: Option<Address>,
}

impl Default for Asset {
    fn default() -> Self {
        Self {
            kind: AssetKind::Native,
            token_address: None,
        }
    }
}

/// Determines the type of a token used by the subnet.
#[repr(u8)]
#[derive(
    Copy,
    Debug,
    Clone,
    Serialize_repr,
    Deserialize_repr,
    PartialEq,
    Eq,
    strum::EnumString,
    strum::VariantNames,
)]
#[strum(serialize_all = "snake_case")]
pub enum AssetKind {
    Native,
    ERC20,
}

#[allow(clippy::large_enum_variant)]
pub enum ConstructParams {
    Eth(EthConstructParams),
    Btc(BtcConstructParams),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EthConstructParams {
    pub parent: SubnetID,
    pub ipc_gateway_addr: Address,
    pub consensus: ConsensusType,
    pub min_validator_stake: TokenAmount,
    pub min_validators: u64,
    pub bottomup_check_period: ChainEpoch,
    pub active_validators_limit: u16,
    pub min_cross_msg_fee: TokenAmount,
    pub permission_mode: PermissionMode,
    pub supply_source: Asset,
    pub collateral_source: Asset,
    pub validator_gater: Address,
    pub validator_rewarder: Address,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcConstructParams {
    pub parent: SubnetID,
    pub min_validator_stake: TokenAmount,
    /// `p`: one unit of power is `10^p` satoshis
    pub power_unit_exponent: u8,
    pub min_validators: u64,
    pub bottomup_check_period: ChainEpoch,
    pub active_validators_limit: u16,
    pub min_cross_msg_fee: TokenAmount,
    pub validator_whitelist: Vec<String>,
    /// `K`: the length of an epoch in Bitcoin blocks
    pub epoch_length: u64,
    /// The fewest and the most epochs for which a collateral seats its owner
    pub min_timeout: u32,
    pub max_timeout: u32,
    /// The smallest deposit that is credited
    pub min_deposit: TokenAmount,
    /// Subnet blocks for which a kill proposal stays open
    pub kill_vote_period: u64,
    /// Epochs a subnet marked to be killed stays operational
    pub kill_delay_period: u64,
    pub fee: BtcFee,
}

/// The sender's fee rate and confirmation of a high fee for a Bitcoin transaction paid by the
/// wallet or an exit transaction.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcFee {
    /// In sat/vB; `None` leaves the fee rate to the provider
    pub fee_rate: Option<u64>,
    pub confirm: bool,
}

// Used by functions join_subnet(), stake(), unstake().
pub enum JoinParams {
    Eth(EthJoinParams),
    Btc(BtcJoinParams),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EthJoinParams {
    pub subnet_id: SubnetID,
    pub sender: Address,
    pub collateral: TokenAmount,
    pub metadata: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcJoinParams {
    pub subnet_id: SubnetID,
    // The x coordinate of the secp256k1 public key of the validator that joins/stakes, hex encoded
    pub public_key: String,
    pub collateral: TokenAmount,
    pub ip: String,
    pub backup_address: String,
    /// Epochs the collateral seats the validator; set for `join-ue`.
    pub epochs: Option<u32>,
    /// `(start, count)` of subnet heights the EOTS nonce commitment covers.
    pub eots_nonces: Option<(u64, u32)>,
    pub fee: BtcFee,
}

/// Consensus types supported by hierarchical consensus
#[derive(PartialEq, Eq, Clone, Copy, Debug, Deserialize_repr, Serialize_repr)]
#[repr(u64)]
pub enum ConsensusType {
    Fendermint,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreFundParams {
    /// The ID of the subnet where the funds will be sent to (child subnet)
    pub subnet_id: SubnetID,
    /// The address to be charged in the parent subnet and pre-funded in the child subnet
    pub dst_address: Address,
    /// Amount to pre-fund
    pub amount: TokenAmount,
}

pub enum FundParams {
    Eth(EthFundParams),
    Btc(BtcFundParams),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EthFundParams {
    /// The gateway address of the parent subnet
    pub parent_gateway_addr: Address,
    /// Target subnet ID (child subnet)
    pub subnet_id: SubnetID,
    /// The address to be charged in the parent subnet
    pub sender: Address,
    /// The address to receive the funds in the child subnet
    pub to: Address,
    /// The amount to fund
    pub amount: TokenAmount,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcFundParams {
    /// The ID of the subnet where the funds will be sent to (child subnet)
    pub subnet_id: SubnetID,
    /// The address to receive the funds in the child subnet
    /// (the charged (sender) address is determined by the loaded bitcoin wallet and cannot be specified in the ipc codebase)
    pub dst_address: Address,
    /// The amount to fund
    pub amount: TokenAmount,
    pub fee: BtcFee,
}

pub enum KillSubnetParams {
    Eth(EthKillSubnetParams),
    Btc(BtcKillSubnetParams),
}

pub struct EthKillSubnetParams {
    pub subnet_id: SubnetID,
    pub sender: Address,
}

pub struct BtcKillSubnetParams {
    pub subnet_id: SubnetID,
}

/// Reward parameters for the Emission Chain. When present, the subnet is the Emission Chain
/// and RewardToken and RewardConfig are deployed at genesis.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewardParams {
    pub activation_height: u64,
    pub snapshot_length: u64,
}
