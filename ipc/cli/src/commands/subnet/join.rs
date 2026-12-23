// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Join subnet cli command handler.

use async_trait::async_trait;
use clap::{Args, Subcommand};

use ipc_api::{subnet::BtcFee, subnet_id::SubnetID, token_amount_from_satoshi};
use ipc_provider::{config::subnet::NetworkType, IpcProvider};

use num_traits::Zero;
use std::{fmt::Debug, str::FromStr};

use crate::{
    f64_to_token_amount, get_ipc_provider, require_fil_addr_from_str, CommandLineHandler, FeeArgs,
    GlobalArguments,
};

/// The command to join a subnet
pub struct JoinSubnet;

impl JoinSubnet {
    async fn join(global: &GlobalArguments, arguments: &JoinSubnetArgs) -> anyhow::Result<()> {
        log::debug!("join subnet with args: {:?}", arguments);
        let subnet_id = SubnetID::from_str(&arguments.subnet)?;
        let mut provider = get_ipc_provider(global)?;

        let conn_to_parent = provider.get_connection(
            &subnet_id
                .parent()
                .ok_or(anyhow::anyhow!("subnet has no parent"))?,
        )?;
        let parent_subnet = conn_to_parent.subnet();

        match parent_subnet.network_type() {
            NetworkType::Fevm => match &arguments.network_specific {
                SpecifiedNetwork::Fevm(fevm_args) => {
                    Self::join_fevm(&mut provider, subnet_id, arguments, fevm_args).await
                }
                _ => Err(anyhow::anyhow!(
                    "FEVM-specific arguments are required for FEVM parent subnet"
                )),
            },
            NetworkType::Btc => match &arguments.network_specific {
                SpecifiedNetwork::Btc(btc_args) => {
                    Self::join_btc(&mut provider, subnet_id, arguments, btc_args).await
                }
                _ => Err(anyhow::anyhow!(
                    "BTC-specific arguments are required for BTC parent subnet"
                )),
            },
        }
    }

    async fn join_fevm(
        provider: &mut IpcProvider,
        subnet_id: SubnetID,
        arguments: &JoinSubnetArgs,
        fevm_args: &FevmJoinArgs,
    ) -> anyhow::Result<()> {
        let from = match &arguments.from {
            Some(address) => Some(require_fil_addr_from_str(address)?),
            None => None,
        };

        if let Some(initial_balance) = fevm_args.initial_balance.filter(|x| !x.is_zero()) {
            log::info!("pre-funding address with {initial_balance}");
            provider
                .pre_fund(
                    subnet_id.clone(),
                    from,
                    f64_to_token_amount(initial_balance)?,
                )
                .await?;
        };

        let epoch = provider
            .join_subnet(
                subnet_id,
                from,
                f64_to_token_amount(fevm_args.collateral)?,
                None,
                None,
                None,
                None,
                BtcFee::default(),
            )
            .await?;
        println!("joined at epoch: {epoch}");

        Ok(())
    }

    async fn join_btc(
        provider: &mut IpcProvider,
        subnet_id: SubnetID,
        arguments: &JoinSubnetArgs,
        btc_args: &BtcJoinArgs,
    ) -> anyhow::Result<()> {
        let from = match &arguments.from {
            Some(address) => Some(require_fil_addr_from_str(address)?),
            None => None,
        };

        let mut fee = btc_args.fee.first();
        let epoch = loop {
            let joined = provider
                .join_subnet(
                    subnet_id.clone(),
                    from,
                    token_amount_from_satoshi(btc_args.collateral),
                    Some(btc_args.ip.clone()),
                    Some(btc_args.backup_address.clone()),
                    None,
                    None,
                    fee,
                )
                .await;
            match joined {
                Err(e) => fee = btc_args.fee.again(e)?,
                Ok(epoch) => break epoch,
            }
        };
        println!("join transaction submitted at height: {epoch}");

        Ok(())
    }
}

#[async_trait]
impl CommandLineHandler for JoinSubnet {
    type Arguments = JoinSubnetArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("join subnet with args: {:?}", arguments);

        JoinSubnet::join(global, arguments).await
    }
}

#[derive(Debug, Args)]
#[command(name = "join", about = "Join a subnet")]
pub struct JoinSubnetArgs {
    #[arg(long, help = "The address that joins the subnet")]
    pub from: Option<String>,
    #[arg(long, help = "The subnet to join")]
    pub subnet: String,
    #[command(subcommand)]
    pub network_specific: SpecifiedNetwork,
}

#[derive(Debug, Subcommand)]
pub enum SpecifiedNetwork {
    #[command(name = "fevm")]
    Fevm(FevmJoinArgs),
    #[command(name = "btc")]
    Btc(BtcJoinArgs),
}

#[derive(Debug, Args)]
pub struct FevmJoinArgs {
    #[arg(
        long,
        help = "The collateral to stake in the subnet (in whole FIL units)"
    )]
    pub collateral: f64,
    #[arg(
        long,
        help = "Optionally add an initial balance to the validator in genesis in the subnet (in whole FIL units)"
    )]
    pub initial_balance: Option<f64>,
}

#[derive(Debug, Args)]
pub struct BtcJoinArgs {
    #[arg(long, help = "The collateral to stake in the subnet (in sats)")]
    pub collateral: u64,
    #[arg(long, help = "The IP address of the validator")]
    pub ip: String,
    #[arg(long, help = "The backup address of the validator")]
    pub backup_address: String,
    #[command(flatten)]
    pub fee: FeeArgs,
}

/// The command to stake in a subnet from validator
pub struct StakeSubnet;

#[async_trait]
impl CommandLineHandler for StakeSubnet {
    type Arguments = StakeSubnetArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("join subnet with args: {:?}", arguments);

        let mut provider = get_ipc_provider(global)?;
        let subnet = SubnetID::from_str(&arguments.subnet)?;

        match &arguments.network_specific {
            StakeSpecifiedNetwork::Fevm(fevm_args) => {
                let from = match &fevm_args.from {
                    Some(address) => Some(require_fil_addr_from_str(address)?),
                    None => None,
                };
                provider
                    .stake(
                        subnet,
                        from,
                        f64_to_token_amount(fevm_args.collateral)?,
                        BtcFee::default(),
                    )
                    .await?;
            }
            StakeSpecifiedNetwork::Btc(btc_args) => {
                let validator_address = match &btc_args.validator_address {
                    Some(address) => Some(require_fil_addr_from_str(address)?),
                    None => None,
                };
                let mut fee = btc_args.fee.first();
                loop {
                    let staked = provider
                        .stake(
                            subnet.clone(),
                            validator_address,
                            token_amount_from_satoshi(btc_args.collateral),
                            fee,
                        )
                        .await;
                    match staked {
                        Err(e) => fee = btc_args.fee.again(e)?,
                        Ok(()) => break,
                    }
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(name = "stake", about = "Add collateral to an already joined subnet")]
pub struct StakeSubnetArgs {
    #[arg(long, help = "The subnet to add collateral to")]
    pub subnet: String,
    #[command(subcommand)]
    pub network_specific: StakeSpecifiedNetwork,
}

#[derive(Debug, Subcommand)]
pub enum StakeSpecifiedNetwork {
    #[command(name = "fevm")]
    Fevm(FevmStakeArgs),
    #[command(name = "btc")]
    Btc(BtcStakeArgs),
}

#[derive(Debug, Args)]
pub struct FevmStakeArgs {
    #[arg(long, help = "The address that stakes in the subnet")]
    pub from: Option<String>,
    #[arg(
        long,
        help = "The collateral to stake in the subnet (in whole FIL units)"
    )]
    pub collateral: f64,
}

#[derive(Debug, Args)]
pub struct BtcStakeArgs {
    #[arg(long, help = "The address that stakes in the subnet")]
    pub validator_address: Option<String>,
    #[arg(long, help = "The collateral to stake in the subnet (in sats)")]
    pub collateral: u64,
    #[command(flatten)]
    pub fee: FeeArgs,
}

/// The command to unstake in a subnet from validator
pub struct UnstakeSubnet;

#[async_trait]
impl CommandLineHandler for UnstakeSubnet {
    type Arguments = UnstakeSubnetArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("join subnet with args: {:?}", arguments);

        let mut provider = get_ipc_provider(global)?;
        let subnet = SubnetID::from_str(&arguments.subnet)?;

        match &arguments.network_specific {
            UnstakeSpecifiedNetwork::Fevm(fevm_args) => {
                let from = match &fevm_args.from {
                    Some(address) => Some(require_fil_addr_from_str(address)?),
                    None => None,
                };
                provider
                    .unstake(subnet, from, f64_to_token_amount(fevm_args.collateral)?)
                    .await?;
            }
            UnstakeSpecifiedNetwork::Btc(btc_args) => {
                provider
                    .unstake(subnet, None, token_amount_from_satoshi(btc_args.collateral))
                    .await?;
            }
        }

        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(
    name = "unstake",
    about = "Remove collateral to an already joined subnet"
)]
pub struct UnstakeSubnetArgs {
    #[arg(long, help = "The subnet to release collateral from")]
    pub subnet: String,
    #[command(subcommand)]
    pub network_specific: UnstakeSpecifiedNetwork,
}

#[derive(Debug, Subcommand)]
pub enum UnstakeSpecifiedNetwork {
    #[command(name = "fevm")]
    Fevm(FevmUnstakeArgs),
    #[command(name = "btc")]
    Btc(BtcUnstakeArgs),
}

#[derive(Debug, Args)]
pub struct FevmUnstakeArgs {
    #[arg(long, help = "The address that unstakes in the subnet")]
    pub from: Option<String>,
    #[arg(
        long,
        help = "The collateral to unstake from the subnet (in whole FIL units)"
    )]
    pub collateral: f64,
}

#[derive(Debug, Args)]
pub struct BtcUnstakeArgs {
    #[arg(long, help = "The collateral to unstake from the subnet (in sats)")]
    pub collateral: u64,
}
