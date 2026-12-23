// Copyright 2022-2024 Protocol Labs
// SPDX-License-Identifier: MIT
//! Create subnet cli command handler.

use std::fmt::Debug;
use std::str::FromStr;

use async_trait::async_trait;
use clap::{Args, Subcommand};
use fvm_shared::address::Address;
use fvm_shared::clock::ChainEpoch;

use ipc_api::subnet::{
    Asset, AssetKind, BtcConstructParams, ConsensusType, ConstructParams, EthConstructParams,
    PermissionMode,
};
use ipc_api::subnet_id::SubnetID;
use ipc_api::token_amount_from_satoshi;
use ipc_provider::config::subnet::NetworkType;
use ipc_provider::config::Subnet;
use ipc_provider::IpcProvider;

use crate::commands::get_ipc_provider;
use crate::commands::subnet::ZERO_ADDRESS;
use crate::{
    f64_to_token_amount, require_fil_addr_from_str, CommandLineHandler, FeeArgs, GlobalArguments,
};

const DEFAULT_ACTIVE_VALIDATORS: u16 = 100;

/// The command to create a new subnet actor.
pub struct CreateSubnet;

impl CreateSubnet {
    pub async fn create(
        global: &GlobalArguments,
        arguments: &CreateSubnetArgs,
    ) -> anyhow::Result<String> {
        let mut provider = get_ipc_provider(global)?;
        let parent = SubnetID::from_str(&arguments.parent)?;

        let conn_to_parent = provider.get_connection(&parent)?;
        let parent_subnet = conn_to_parent.subnet();

        let create = match (parent_subnet.network_type(), &arguments.network_specific) {
            // Create a subnet from a FEVM parent
            (NetworkType::Fevm, SpecifiedNetwork::Fevm(fevm_args)) => {
                Self::create_fevm(
                    &mut provider,
                    parent.clone(),
                    parent_subnet,
                    arguments,
                    fevm_args,
                )
                .await
            }
            // Create a subnet from a BTC parent
            (NetworkType::Btc, SpecifiedNetwork::Btc(btc_args)) => {
                Self::create_btc(&mut provider, parent.clone(), arguments, btc_args).await
            }
            _ => Err(anyhow::anyhow!(
                "Invalid network type or network-specific arguments"
            )),
        };

        let child = create?;
        // Append the new child to the parent subnet id
        let new_subnet_id = SubnetID::new_from_parent(&parent, child);
        Ok(new_subnet_id.to_string())
    }

    async fn create_fevm(
        provider: &mut IpcProvider,
        parent: SubnetID,
        parent_subnet: &Subnet,
        arguments: &CreateSubnetArgs,
        fevm_args: &FevmArgs,
    ) -> anyhow::Result<Address> {
        let from = match &fevm_args.from {
            Some(address) => Some(require_fil_addr_from_str(address)?),
            None => None,
        };

        let supply_source = parse_supply_source(fevm_args)?;
        let collateral_source = parse_collateral_source(fevm_args)?;

        let raw_addr = fevm_args
            .validator_gater
            .clone()
            .unwrap_or(ZERO_ADDRESS.to_string());
        let validator_gater = require_fil_addr_from_str(&raw_addr)?;

        let raw_addr = fevm_args
            .validator_rewarder
            .clone()
            .unwrap_or(ZERO_ADDRESS.to_string());
        let validator_rewarder = require_fil_addr_from_str(&raw_addr)?;

        let construct_params = ConstructParams::Eth(EthConstructParams {
            parent: parent.clone(),
            ipc_gateway_addr: parent_subnet.gateway_addr(),
            consensus: ConsensusType::Fendermint,
            min_validators: arguments.min_validators,
            min_validator_stake: f64_to_token_amount(fevm_args.min_validator_stake)?,
            bottomup_check_period: arguments.bottomup_check_period,
            active_validators_limit: arguments
                .active_validators_limit
                .unwrap_or(DEFAULT_ACTIVE_VALIDATORS),
            min_cross_msg_fee: f64_to_token_amount(fevm_args.min_cross_msg_fee)?,
            permission_mode: fevm_args.permission_mode,
            supply_source,
            collateral_source,
            validator_gater,
            validator_rewarder,
        });

        let addr = provider
            .create_subnet(from, parent.clone(), construct_params)
            .await?;

        Ok(addr)
    }

    async fn create_btc(
        provider: &mut IpcProvider,
        parent: SubnetID,
        arguments: &CreateSubnetArgs,
        btc_args: &BtcArgs,
    ) -> anyhow::Result<Address> {
        let whitelist = btc_args
            .validator_whitelist
            .split(',')
            .map(|str| str.to_string())
            .collect();

        let mut construct_params = BtcConstructParams {
            parent: parent.clone(),
            min_validators: arguments.min_validators,
            min_validator_stake: token_amount_from_satoshi(btc_args.min_validator_stake),
            power_unit_exponent: btc_args.power_unit_exponent,
            bottomup_check_period: arguments.bottomup_check_period,
            active_validators_limit: arguments
                .active_validators_limit
                .unwrap_or(DEFAULT_ACTIVE_VALIDATORS),
            min_cross_msg_fee: token_amount_from_satoshi(btc_args.min_cross_msg_fee),
            validator_whitelist: whitelist,
            epoch_length: btc_args.epoch_length,
            min_timeout: btc_args.min_timeout,
            max_timeout: btc_args.max_timeout,
            min_deposit: token_amount_from_satoshi(btc_args.min_deposit),
            kill_vote_period: btc_args.kill_vote_period,
            kill_delay_period: btc_args.kill_delay_period,
            fee: btc_args.fee.first(),
        };

        loop {
            let params = ConstructParams::Btc(construct_params.clone());
            match provider.create_subnet(None, parent.clone(), params).await {
                Err(e) => construct_params.fee = btc_args.fee.again(e)?,
                created => return created,
            }
        }
    }
}

fn parse_supply_source(fevm_args: &FevmArgs) -> anyhow::Result<Asset> {
    let token_address = if let Some(addr) = &fevm_args.supply_source_address {
        Some(require_fil_addr_from_str(addr)?)
    } else {
        None
    };
    Ok(Asset {
        kind: fevm_args.supply_source_kind,
        token_address,
    })
}

fn parse_collateral_source(fevm_args: &FevmArgs) -> anyhow::Result<Asset> {
    let Some(ref kind) = fevm_args.collateral_source_kind else {
        return Ok(Asset::default());
    };

    let token_address = if let Some(addr) = &fevm_args.collateral_source_address {
        Some(require_fil_addr_from_str(addr)?)
    } else {
        None
    };

    Ok(Asset {
        kind: *kind,
        token_address,
    })
}

#[async_trait]
impl CommandLineHandler for CreateSubnet {
    type Arguments = CreateSubnetArgs;

    async fn handle(global: &GlobalArguments, arguments: &Self::Arguments) -> anyhow::Result<()> {
        log::debug!("create subnet with args: {:?}", arguments);

        let subnet_id = CreateSubnet::create(global, arguments).await?;

        log::info!("created subnet with id: {}", subnet_id);

        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(name = "create", about = "Create a new subnet")]
pub struct CreateSubnetArgs {
    #[arg(long, help = "The parent subnet to create the new actor in")]
    pub parent: String,

    #[arg(
        long,
        help = "Minimum number of validators required to bootstrap the subnet"
    )]
    pub min_validators: u64,

    #[arg(long, help = "The bottom up checkpoint period in number of blocks")]
    pub bottomup_check_period: ChainEpoch,

    #[arg(long, help = "The max number of active validators in subnet")]
    pub active_validators_limit: Option<u16>,

    #[command(subcommand)]
    pub network_specific: SpecifiedNetwork,
}

#[derive(Debug, Subcommand)]
pub enum SpecifiedNetwork {
    #[command(name = "fevm")]
    Fevm(FevmArgs),
    #[command(name = "btc")]
    Btc(BtcArgs),
}

#[derive(Debug, Args)]
pub struct FevmArgs {
    #[arg(long, help = "The address that creates the subnet")]
    pub from: Option<String>,

    #[arg(
        long,
        help = "The minimum number of collateral required for validators in (in whole FIL; the minimum is 1 nanoFIL)"
    )]
    pub min_validator_stake: f64,

    #[arg(
        long,
        default_value = "0.000001",
        help = "Minimum fee for cross-net messages in subnet (in whole FIL; the minimum is 1 nanoFIL)"
    )]
    pub min_cross_msg_fee: f64,

    #[arg(
        long,
        help = "The permission mode for the subnet: collateral, federated and static",
        value_parser = PermissionMode::from_str,
    )]
    pub permission_mode: PermissionMode,

    #[arg(
        long,
        help = "The kind of supply source of a subnet on its parent subnet: native or erc20",
        value_parser = AssetKind::from_str,
    )]
    pub supply_source_kind: AssetKind,

    #[arg(
        long,
        help = "The address of supply source of a subnet on its parent subnet. None if kind is native"
    )]
    pub supply_source_address: Option<String>,
    #[arg(
        long,
        help = "The address of validator gating contract. None if validator gating is disabled"
    )]
    pub validator_gater: Option<String>,
    #[arg(long, help = "The address of validator rewarder contract.")]
    pub validator_rewarder: Option<String>,
    #[arg(
        long,
        help = "The kind of collateral source of a subnet on its parent subnet: native or erc20",
        value_parser = AssetKind::from_str,
    )]
    pub collateral_source_kind: Option<AssetKind>,
    #[arg(
        long,
        help = "The address of collateral source of a subnet on its parent subnet. None if kind is native"
    )]
    pub collateral_source_address: Option<String>,
}

#[derive(Debug, Args)]
pub struct BtcArgs {
    #[arg(
        long,
        help = "The minimum number of collateral required for validators (in satoshis)"
    )]
    pub min_validator_stake: u64,

    #[arg(
        long,
        help = "The power unit exponent p: one unit of power is 10^p satoshis of collateral"
    )]
    pub power_unit_exponent: u8,

    #[arg(
        long,
        default_value = "1",
        help = "Minimum fee for cross-net messages in subnet (in satoshis, the default is 1 satoshi)"
    )]
    pub min_cross_msg_fee: u64,

    #[arg(
        long,
        help = "A comma-separated list of bitcoin x-only public keys that can join the subnet before it is bootstrapped"
    )]
    pub validator_whitelist: String,

    #[arg(long, help = "The length of an epoch in Bitcoin blocks (K)")]
    pub epoch_length: u64,

    #[arg(
        long,
        help = "The fewest epochs for which a collateral seats its validator"
    )]
    pub min_timeout: u32,

    #[arg(
        long,
        help = "The most epochs for which a collateral seats its validator"
    )]
    pub max_timeout: u32,

    #[arg(long, help = "The smallest deposit the subnet credits (in satoshis)")]
    pub min_deposit: u64,

    #[arg(
        long,
        help = "The number of subnet blocks for which a kill proposal stays open"
    )]
    pub kill_vote_period: u64,

    #[arg(
        long,
        help = "The number of epochs a subnet marked to be killed stays operational"
    )]
    pub kill_delay_period: u64,

    #[command(flatten)]
    pub fee: FeeArgs,
}
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Command {
        #[command(flatten)]
        args: CreateSubnetArgs,
    }

    fn arguments() -> Vec<String> {
        [
            "create",
            "--parent",
            "/b4",
            "--min-validators",
            "4",
            "--bottomup-check-period",
            "30",
            "btc",
            "--min-validator-stake",
            "100000",
            "--power-unit-exponent",
            "4",
            "--validator-whitelist",
            "key1,key2,key3,key4",
            "--epoch-length",
            "144",
            "--min-timeout",
            "1",
            "--max-timeout",
            "128",
            "--min-deposit",
            "330",
            "--kill-vote-period",
            "36",
            "--kill-delay-period",
            "5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn btc_create_parses_every_epoch_parameter_in_the_documented_position() {
        let parsed = Command::try_parse_from(arguments()).unwrap();
        assert_eq!(parsed.args.parent, "/b4");
        assert_eq!(parsed.args.min_validators, 4);
        assert_eq!(parsed.args.bottomup_check_period, 30);
        let SpecifiedNetwork::Btc(btc) = parsed.args.network_specific else {
            panic!("expected btc")
        };
        assert_eq!(btc.min_validator_stake, 100000);
        assert_eq!(btc.power_unit_exponent, 4);
        assert_eq!(btc.validator_whitelist, "key1,key2,key3,key4");
        assert_eq!(btc.epoch_length, 144);
        assert_eq!((btc.min_timeout, btc.max_timeout), (1, 128));
        assert_eq!(btc.min_deposit, 330);
        assert_eq!((btc.kill_vote_period, btc.kill_delay_period), (36, 5));
        assert_eq!(btc.min_cross_msg_fee, 1);
    }

    #[test]
    fn btc_create_requires_each_epoch_parameter_explicitly() {
        for flag in [
            "--power-unit-exponent",
            "--epoch-length",
            "--min-timeout",
            "--max-timeout",
            "--min-deposit",
            "--kill-vote-period",
            "--kill-delay-period",
        ] {
            let mut args = arguments();
            let i = args.iter().position(|s| s == flag).unwrap();
            args.drain(i..i + 2);
            assert!(Command::try_parse_from(args).is_err(), "missing {flag}");
        }
    }

    #[test]
    fn btc_create_rejects_negative_and_overwide_epoch_values() {
        for (flag, bad) in [
            ("--power-unit-exponent", "256"),
            ("--epoch-length", "18446744073709551616"),
            ("--min-timeout", "4294967296"),
            ("--max-timeout", "4294967296"),
            ("--min-deposit", "-1"),
            ("--kill-vote-period", "-1"),
            ("--kill-delay-period", "-1"),
        ] {
            let mut args = arguments();
            let i = args.iter().position(|s| s == flag).unwrap();
            args[i + 1] = bad.into();
            assert!(Command::try_parse_from(args).is_err(), "{flag} {bad}");
        }
    }
}
