// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.23;

import {GatewayActorModifiers} from "../lib/LibGatewayActorStorage.sol";
import {SubnetActorGetterFacet} from "../subnet/SubnetActorGetterFacet.sol";
import {BURNT_FUNDS_ACTOR} from "../constants/Constants.sol";
import {IpcEnvelope, IpcMsgKind} from "../structs/CrossNet.sol";
import {IWrappedToken} from "../interfaces/IWrappedToken.sol";
import {IERC165} from "../interfaces/IERC165.sol";
import {CrossMsgHelper} from "../lib/CrossMsgHelper.sol";
import {FvmAddress} from "../structs/FvmAddress.sol";
import {FvmAddressHelper} from "../lib/FvmAddressHelper.sol";
import {SubnetID, IPCAddress, Subnet, Asset} from "../structs/Subnet.sol";
import {Membership, AssetKind} from "../structs/Subnet.sol";
import {AlreadyRegisteredSubnet, CannotReleaseZero, MethodNotAllowed, NotEnoughFunds, NotEnoughFundsToRelease, NotEnoughCollateral, NotEmptySubnetCircSupply, NotRegisteredSubnet, InvalidXnetMessage, InvalidXnetMessageReason, TokenNotRegistered, InsufficientTokenAllowance, InsufficientTokenBalance, ZeroTransferAmount} from "../errors/IPCErrors.sol";
import {LibGateway} from "../lib/LibGateway.sol";
import {SubnetIDHelper} from "../lib/SubnetIDHelper.sol";
import {FilAddress} from "fevmate/contracts/utils/FilAddress.sol";
import {ReentrancyGuard} from "../lib/LibReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {AssetHelper} from "../lib/AssetHelper.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

string constant ERR_CHILD_SUBNET_NOT_ALLOWED = "Subnet does not allow child subnets";

/// @dev 546 sat in wei, the largest dust limit of any Bitcoin address type.
uint256 constant LARGEST_DUST_LIMIT = 546e10;
/// @dev 330 sat in wei, the dust limit of a P2TR output.
uint256 constant P2TR_DUST_LIMIT = 330e10;

contract GatewayManagerFacet is GatewayActorModifiers, ReentrancyGuard {
    using FilAddress for address payable;
    using SubnetIDHelper for SubnetID;
    using AssetHelper for Asset;
    using EnumerableSet for EnumerableSet.Bytes32Set;

    /// @notice register a subnet in the gateway. It is called by a subnet when it reaches the threshold stake
    /// @dev The subnet can optionally pass a genesis circulating supply that would be pre-allocated in the
    /// subnet from genesis (without having to wait for the subnet to be spawned to propagate the funds).
    function register(uint256 genesisCircSupply, uint256 collateral) external payable {
        // If L2+ support is not enabled, only allow the registration of new
        // subnets in the root
        if (s.networkName.route.length + 1 >= s.maxTreeDepth) {
            revert MethodNotAllowed(ERR_CHILD_SUBNET_NOT_ALLOWED);
        }

        if (genesisCircSupply > 0) {
            SubnetActorGetterFacet(msg.sender).supplySource().lock(genesisCircSupply);
        }
        if (collateral > 0) {
            SubnetActorGetterFacet(msg.sender).collateralSource().lock(collateral);
        }

        SubnetID memory subnetId = s.networkName.createSubnetId(msg.sender);

        (bool registered, Subnet storage subnet) = LibGateway.getSubnet(subnetId);
        if (registered) {
            revert AlreadyRegisteredSubnet();
        }

        subnet.id = subnetId;
        subnet.stake = collateral;
        subnet.genesisEpoch = block.number;
        subnet.circSupply = genesisCircSupply;

        s.subnetKeys.add(subnetId.toHash());
        s.totalSubnets += 1;
    }

    /// @notice addStake - add collateral for an existing subnet
    function addStake(uint256 amount) external payable {
        if (amount == 0) {
            revert NotEnoughFunds();
        }

        // The fund flow for stake is from Validator -> SubnetActor -> Gateway.
        // Because msg.sender is actually the subnet actor, this method sends the fund from
        // the subnet actor caller the gateway.
        SubnetActorGetterFacet(msg.sender).collateralSource().lock(amount);

        (bool registered, Subnet storage subnet) = LibGateway.getSubnet(msg.sender);

        if (!registered) {
            revert NotRegisteredSubnet();
        }

        subnet.stake += amount;
    }

    /// @notice release collateral for an existing subnet.
    /// @dev it can be used to release the stake or reward of the validator.
    /// @param amount The amount of stake to be released.
    function releaseStake(uint256 amount) external nonReentrant {
        if (amount == 0) {
            revert CannotReleaseZero();
        }

        (bool registered, Subnet storage subnet) = LibGateway.getSubnet(msg.sender);

        if (!registered) {
            revert NotRegisteredSubnet();
        }
        if (subnet.stake < amount) {
            revert NotEnoughFundsToRelease();
        }

        subnet.stake -= amount;

        // Release fund flows from Gateway -> SubnetActor -> ReleaseQueue (Locking) -> Validator.
        // Because msg.sender is actually the subnet actor, this method sends the fund back to
        // the subnet actor caller.
        SubnetActorGetterFacet(msg.sender).collateralSource().transferFunds(payable(msg.sender), amount);
    }

    /// @notice kill an existing subnet.
    /// @dev The subnet's balance must be empty.
    function kill() external {
        (bool registered, Subnet storage subnet) = LibGateway.getSubnet(msg.sender);

        if (!registered) {
            revert NotRegisteredSubnet();
        }
        // gas-opt: original check: subnet.circSupply > 0
        if (subnet.circSupply != 0) {
            revert NotEmptySubnetCircSupply();
        }

        uint256 stake = subnet.stake;
        bytes32 id = subnet.id.toHash();

        s.totalSubnets -= 1;
        delete s.subnets[id];

        s.subnetKeys.remove(id);
        SubnetActorGetterFacet(msg.sender).collateralSource().transferFunds(payable(msg.sender), stake);
    }

    /// @notice credits the received value to the specified address in the specified child subnet.
    ///
    /// @dev There may be an associated fee that gets distributed to validators in the subnet. Currently this fee is zero,
    ///     i.e. funding a subnet is free.
    ///
    /// @param subnetId: the destination subnet for the funds.
    /// @param to: the address to which to credit funds in the destination subnet.
    function fund(SubnetID calldata subnetId, FvmAddress calldata to) external payable {
        if (msg.value == 0) {
            // prevent spamming if there's no value to fund.
            revert InvalidXnetMessage(InvalidXnetMessageReason.Value);
        }
        // slither-disable-next-line unused-return
        (bool registered, ) = LibGateway.getSubnet(subnetId);
        if (!registered) {
            revert NotRegisteredSubnet();
        }

        // Validate that the supply strategy is native.
        Asset memory supplySource = SubnetActorGetterFacet(subnetId.getActor()).supplySource();
        supplySource.expect(AssetKind.Native);

        IpcEnvelope memory crossMsg = CrossMsgHelper.createFundMsg({
            subnet: subnetId,
            signer: msg.sender,
            to: to,
            value: msg.value
        });

        // commit top-down message.
        LibGateway.commitTopDownMsg(crossMsg);
    }

    /// @notice Sends funds to a specified subnet receiver using ERC20 tokens.
    /// @dev This function locks the amount of ERC20 tokens into custody and then mints the supply in the specified subnet.
    ///     It checks if the subnet's supply strategy is ERC20 and if not, the operation is reverted.
    ///     It allows for free injection of funds into a subnet and is protected against reentrancy.
    /// @param subnetId The ID of the subnet where the funds will be sent to.
    /// @param to The funded address.
    /// @param amount The amount of ERC20 tokens to be sent.
    function fundWithToken(SubnetID calldata subnetId, FvmAddress calldata to, uint256 amount) external nonReentrant {
        if (amount == 0) {
            // prevent spamming if there's no value to fund.
            revert InvalidXnetMessage(InvalidXnetMessageReason.Value);
        }
        // slither-disable-next-line unused-return
        (bool registered, ) = LibGateway.getSubnet(subnetId);
        if (!registered) {
            revert NotRegisteredSubnet();
        }

        // Check that the supply strategy is ERC20.
        // There is no need to check whether the subnet exists. If it doesn't exist, the call to getter will revert.
        // LibGateway.commitTopDownMsg will also revert if the subnet doesn't exist.
        Asset memory supplySource = SubnetActorGetterFacet(subnetId.getActor()).supplySource();
        supplySource.expect(AssetKind.ERC20);

        // Locks a specified amount into custody, adjusting for tokens with transfer fees. This operation
        // accommodates inflationary tokens, potentially reflecting a higher effective locked amount.
        // Operation reverts if the effective transferred amount is zero.
        uint256 transferAmount = supplySource.lock({value: amount});

        // Create the top-down message to mint the supply in the subnet.
        IpcEnvelope memory crossMsg = CrossMsgHelper.createFundMsg({
            subnet: subnetId,
            signer: msg.sender,
            to: to,
            value: transferAmount
        });

        // Commit top-down message.
        LibGateway.commitTopDownMsg(crossMsg);
    }

    /// @dev Reverts unless the value is a whole number of satoshis and at least `minimum`.
    function checkValue(uint256 minimum) private view {
        if (msg.value < minimum || msg.value % 1e10 != 0) {
            revert InvalidXnetMessage(InvalidXnetMessageReason.Value);
        }
    }

    /// @notice release() burns the received value locally in subnet and commits a bottom-up message to release the assets in the parent.
    ///         The local supply of a subnet is always the native coin, so this method doesn't have to deal with tokens.
    ///
    /// @param to: the address to which to credit funds in the parent subnet.
    function release(FvmAddress calldata to) external payable {
        checkValue(LARGEST_DUST_LIMIT);
        IpcEnvelope memory crossMsg = CrossMsgHelper.createReleaseMsg({
            subnet: s.networkName,
            signer: msg.sender,
            to: to,
            value: msg.value
        });

        LibGateway.commitBottomUpMsg(crossMsg);
        // burn funds that are being released
        payable(BURNT_FUNDS_ACTOR).sendValue(msg.value);
    }

    /// @notice transfer() burns the received value locally in subnet and commits a bottom-up message to transfer the assets in the destination subnet.
    ///         It is similar to release(), the only difference is that the created IpcEnvelope contains in the `to` field the `dstSubnet`, instead of the parent subnet.
    ///         The local supply of a subnet is always the native coin, so this method doesn't have to deal with tokens.
    ///
    /// @param to: the address to which to credit funds in the destination subnet.
    /// @param dstSubnet: the destination subnet.
    function transfer(FvmAddress calldata to, SubnetID calldata dstSubnet) external payable {
        checkValue(P2TR_DUST_LIMIT);

        IpcEnvelope memory crossMsg = CrossMsgHelper.createTransferMsg({
            from: IPCAddress({subnetId: s.networkName, rawAddress: FvmAddressHelper.from(msg.sender)}),
            to: IPCAddress({subnetId: dstSubnet, rawAddress: to}),
            value: msg.value
        });

        LibGateway.commitBottomUpMsg(crossMsg);
        // burn funds that are being released
        payable(BURNT_FUNDS_ACTOR).sendValue(msg.value);
    }

    /// @notice Initiate a cross-subnet ERC20 transfer, transfering `localToken`.
    ///         Case A — `localToken` is natively/locally deployed on this subnet:
    ///                   the amount is locked in the Gateway.
    ///         Case B — `localToken` is natively/locally deployed on a different
    ///                   subnet: the amount is burned.
    /// @param to           Recipient address on the destination subnet.
    /// @param dstSubnet    Destination subnet ID.
    /// @param localToken   Address of the token on this subnet (plain ERC20 or WrappedToken).
    /// @param amount       Amount to transfer.
    function transferErc(
        address to,
        SubnetID calldata dstSubnet,
        address localToken,
        uint256 amount
    ) external nonReentrant {
        SubnetID memory homeSubnet;
        address homeToken;
        bool isBurn;

        if (amount == 0) {
            revert ZeroTransferAmount();
        }

        // Detect WrappedToken via ERC165 — burn path; else lock path.
        bool isWrapped = false;
        try IERC165(localToken).supportsInterface(type(IWrappedToken).interfaceId) returns (bool result) {
            isWrapped = result;
        } catch {}

        // Case B: The token is natively/locally deployed on another subnet,
        // denoted `homeSubnet`, where its address is `homeToken`.
        if (isWrapped) {
            homeSubnet = IWrappedToken(localToken).homeSubnet();
            homeToken = IWrappedToken(localToken).homeTokenAddress();
            IWrappedToken(localToken).burnFrom(msg.sender, amount);
            isBurn = true;
        } else {
        // Case A: The token is native on this subnet. It must be declared
        // as Bridgeable in order to support transfers to other subnets.
            if (!s.registeredBridgeableTokens[localToken]) {
                revert TokenNotRegistered();
            }
            uint256 allowance = IERC20(localToken).allowance(msg.sender, address(this));
            if (allowance < amount) {
                revert InsufficientTokenAllowance(amount, allowance);
            }
            uint256 balance = IERC20(localToken).balanceOf(msg.sender);
            if (balance < amount) {
                revert InsufficientTokenBalance(amount, balance);
            }
            IERC20(localToken).transferFrom(msg.sender, address(this), amount);
            homeSubnet = s.networkName;
            homeToken = localToken;
            isBurn = false;
        }

        // Pre-read the nonce so we can compute the envelope hash after nonce assignment.
        uint64 assignedNonce = s.bottomUpNonce;

        IpcEnvelope memory envelope = IpcEnvelope({
            kind: IpcMsgKind.ErcTransfer,
            from: IPCAddress({subnetId: s.networkName, rawAddress: FvmAddressHelper.from(msg.sender)}),
            to: IPCAddress({subnetId: dstSubnet, rawAddress: FvmAddressHelper.from(to)}),
            value: 0,
            nonce: assignedNonce,
            message: abi.encode(homeSubnet, homeToken, amount)
        });

        LibGateway.commitBottomUpMsg(envelope);
    }
}
