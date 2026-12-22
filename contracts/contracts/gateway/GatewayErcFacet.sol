// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.23;

import {GatewayActorModifiers} from "../lib/LibGatewayActorStorage.sol";
import {TokenMetadata} from "../lib/LibGatewayActorStorage.sol";
import {SubnetID, IPCAddress} from "../structs/Subnet.sol";
import {SubnetIDHelper} from "../lib/SubnetIDHelper.sol";
import {IpcEnvelope, IpcMsgKind, BottomUpMsgBatch} from "../structs/CrossNet.sol";
import {FvmAddressHelper} from "../lib/FvmAddressHelper.sol";
import {LibGateway} from "../lib/LibGateway.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {NotTokenOwner, InvalidTokenRegistration} from "../errors/IPCErrors.sol";

/// @dev Maximum number of registered tokens read cyclically per checkpoint, besides those of its ERC20 transfers.
uint256 constant MAX_CYCLIC_SUPPLY_READS = 100;
/// @dev Gas of one read of a token's total supply.
uint256 constant SUPPLY_READ_GAS = 30000;

/// @dev Minimal interface for tokens that expose an owner() function (EIP-173 / Ownable).
interface IERC20Ownable {
    function owner() external view returns (address);
}

/// @notice Gateway facet for ERC20 token bridging registration.
///         Handles home-subnet token registration and cross-subnet metadata propagation.
contract GatewayErcFacet is GatewayActorModifiers {
    using SubnetIDHelper for SubnetID;

    /// @notice Emitted when a token is registered for cross-subnet bridging on its home subnet.
    /// An ERC20 token is uniquely identified by the pair (homeSubnet, token),
    /// where homeSubnet is the subnet in which it is natively/locally deployed.
    event ErcTokenRegistered(
        SubnetID homeSubnet,
        address indexed token,
        string name,
        string symbol,
        uint8 decimals
    );

    /// @notice Register a locally-deployed ERC20 token for cross-subnet bridging.
    ///         Caller must be the token owner (via Ownable.owner()).
    ///         Idempotent: a second call for the same token is silently ignored — first write wins.
    /// @param tokenAddress The address of the ERC20 token to register.
    function registerBridgeableToken(address tokenAddress) external {
        if (IERC20Ownable(tokenAddress).owner() != msg.sender) {
            revert NotTokenOwner();
        }

        // Idempotent: first write wins — prevents a second ErcTokenRegistered event
        // with different metadata, which would break cross-subnet metadata agreement.
        if (s.registeredBridgeableTokens[tokenAddress]) {
            return;
        }

        string memory name = IERC20Metadata(tokenAddress).name();
        string memory symbol = IERC20Metadata(tokenAddress).symbol();
        uint8 dec = IERC20Metadata(tokenAddress).decimals();
        uint256 initialSupply = IERC20(tokenAddress).totalSupply();
        uint256 nameLength = bytes(name).length;
        uint256 symbolLength = bytes(symbol).length;
        if (
            nameLength == 0 ||
            nameLength > 64 ||
            symbolLength == 0 ||
            symbolLength > 32 ||
            initialSupply > uint256(type(int256).max)
        ) {
            revert InvalidTokenRegistration();
        }

        s.registeredBridgeableTokens[tokenAddress] = true;
        s.registeredTokenAddresses.push(tokenAddress);
        s.lastCheckpointedSupply[tokenAddress] = initialSupply;

        bytes32 key = keccak256(abi.encode(s.networkName, tokenAddress));
        s.tokenMetadata[key] = TokenMetadata({name: name, symbol: symbol, decimals: dec});

        // Commit bottom-up ErcRegistration message for propagation to Bitcoin and all subnets.
        IpcEnvelope memory envelope = IpcEnvelope({
            kind: IpcMsgKind.ErcRegistration,
            from: IPCAddress({subnetId: s.networkName, rawAddress: FvmAddressHelper.from(msg.sender)}),
            to: IPCAddress({subnetId: s.networkName.getParentSubnet(), rawAddress: FvmAddressHelper.from(address(0))}),
            value: 0,
            nonce: 0,
            message: abi.encode(s.networkName, tokenAddress, name, symbol, dec, initialSupply)
        });
        s.tokenRegistrationHeight[tokenAddress] = LibGateway.commitBottomUpMsg(envelope);

        emit ErcTokenRegistered(s.networkName, tokenAddress, name, symbol, dec);
    }

    /// @notice Store token metadata received via IPC:ETR from Bitcoin.
    ///         Called by the btc manager after an IPC:ETR record is confirmed on Bitcoin.
    ///         Idempotent: if metadata for this (homeSubnet, homeToken) already exists, the call
    ///         is silently ignored — first write wins, preserving cross-subnet agreement.
    /// @param homeSubnet       The subnet where the token is natively deployed.
    /// @param homeToken        The token address on its home subnet.
    /// @param name             Token name.
    /// @param symbol           Token symbol.
    /// @param decimals         Token decimals.
    function recordTokenMetadata(
        SubnetID calldata homeSubnet,
        address homeToken,
        string calldata name,
        string calldata symbol,
        uint8 decimals
    ) external {
        bytes32 key = keccak256(abi.encode(homeSubnet, homeToken));
        // First write wins — metadata is immutable once recorded.
        if (bytes(s.tokenMetadata[key].name).length != 0) {
            return;
        }
        s.tokenMetadata[key] = TokenMetadata({name: name, symbol: symbol, decimals: decimals});
    }

    /// @notice Supply adjustments of the checkpoint at `height`: for each token read, the net change of its total
    ///         supply since its previous read, if not 0. Reads first the home tokens of the checkpoint's ERC20
    ///         transfers, then at most `MAX_CYCLIC_SUPPLY_READS` registered tokens from `supplyReadStart`,
    ///         cyclically, each token at most once. Tokens whose registration a later checkpoint carries are not read.
    /// @return tokens  The tokens with a supply adjustment.
    /// @return deltas  Their supply adjustments (positive = mint, negative = burn).
    function reportSupplyAdjustments(
        uint256 height
    ) external systemActorOnly returns (address[] memory tokens, int256[] memory deltas) {
        address[] memory read = _transferTokens(height);
        uint256 n = s.registeredTokenAddresses.length;
        uint256 visits = n < MAX_CYCLIC_SUPPLY_READS ? n : MAX_CYCLIC_SUPPLY_READS;
        tokens = new address[](read.length + visits);
        deltas = new int256[](read.length + visits);
        uint256 count;

        for (uint256 i; i < read.length; ++i) {
            count = _readSupply(read[i], height, tokens, deltas, count);
        }
        uint256 start = s.supplyReadStart;
        for (uint256 j; j < visits; ++j) {
            address token = s.registeredTokenAddresses[(start + j) % n];
            if (!_contains(read, token)) {
                count = _readSupply(token, height, tokens, deltas, count);
            }
        }
        if (n != 0) {
            s.supplyReadStart = (start + visits) % n;
        }

        assembly ("memory-safe") {
            mstore(tokens, count)
            mstore(deltas, count)
        }
    }

    /// @dev The registered home tokens of the ERC20 transfers in the batch at `height` whose home subnet is this
    ///      subnet, each once, in message order.
    function _transferTokens(uint256 height) private view returns (address[] memory read) {
        (bool exists, BottomUpMsgBatch storage batch) = LibGateway.getBottomUpMsgBatch(height);
        uint256 msgCount = exists ? batch.msgs.length : 0;
        read = new address[](msgCount);
        uint256 count;
        bytes32 home = keccak256(abi.encode(s.networkName));
        for (uint256 i; i < msgCount; ++i) {
            IpcEnvelope storage m = batch.msgs[i];
            if (m.kind != IpcMsgKind.ErcTransfer) continue;
            (SubnetID memory homeSubnet, address token, ) = abi.decode(m.message, (SubnetID, address, uint256));
            if (keccak256(abi.encode(homeSubnet)) != home || !s.registeredBridgeableTokens[token]) continue;
            if (!_contains(read, token)) {
                read[count++] = token;
            }
        }
        assembly ("memory-safe") {
            mstore(read, count)
        }
    }

    /// @dev Reads the total supply of `token` and, if it changed since the previous read, appends the change at
    ///      `count` and stores the new supply. A failed read (call failure, fewer than 32 bytes returned, a value
    ///      above `type(int256).max`) reports nothing.
    function _readSupply(
        address token,
        uint256 height,
        address[] memory tokens,
        int256[] memory deltas,
        uint256 count
    ) private returns (uint256) {
        if (s.tokenRegistrationHeight[token] > height) return count;

        bytes4 selector = IERC20.totalSupply.selector;
        bool ok;
        uint256 supply;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            ok := staticcall(SUPPLY_READ_GAS, token, ptr, 4, ptr, 32)
            ok := and(ok, gt(returndatasize(), 31))
            supply := mload(ptr)
        }
        if (!ok || supply > uint256(type(int256).max)) return count;

        int256 delta = int256(supply) - int256(s.lastCheckpointedSupply[token]);
        if (delta == 0) return count;
        s.lastCheckpointedSupply[token] = supply;
        tokens[count] = token;
        deltas[count] = delta;
        return count + 1;
    }

    function _contains(address[] memory list, address token) private pure returns (bool) {
        for (uint256 i; i < list.length; ++i) {
            if (list[i] == token) return true;
        }
        return false;
    }
}
