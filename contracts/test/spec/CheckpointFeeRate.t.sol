// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {IntegrationTestBase} from "../IntegrationTestBase.sol";
import {ActivityHelper} from "../helpers/ActivityHelper.sol";
import {GatewayFacetsHelper} from "../helpers/GatewayFacetsHelper.sol";
import {GatewayDiamond} from "../../contracts/GatewayDiamond.sol";
import {BottomUpCheckpoint, IpcEnvelope} from "../../contracts/structs/CrossNet.sol";
import {CheckpointFeeRate} from "../../contracts/structs/Bitcoin.sol";
import {Validator} from "../../contracts/structs/Subnet.sol";
import {StakingChangeRequest, StakingChange, StakingOperation} from "../../contracts/structs/Subnet.sol";
import {NotAuthorized, ZeroFeeEstimate} from "../../contracts/errors/IPCErrors.sol";
import {FilAddress} from "fevmate/contracts/utils/FilAddress.sol";

contract CheckpointFeeRateTest is IntegrationTestBase {
    using GatewayFacetsHelper for GatewayDiamond;

    uint256 constant H = 100;

    function testMedianOfTheEstimatesIncludedFromHMinus5ToHMinus1() public {
        // Validator 1 alone does not count, and validator 0 included would give 50.
        uint256[2] memory outside = [H - 6, H];
        for (uint256 i; i < outside.length; i++) {
            _gateway(2, 2, 3);
            _post(0, 50, outside[i]);
            _post(1, 50, H - 5);
            _post(2, 60, H - 1);
            _create(H, 0);
            _assertRate(H, 60, H);
        }
    }

    function testTheLatestEstimateOfEachValidatorCounts() public {
        _gateway(1, 1, 1);
        _post(0, 20, H - 5);
        _post(1, 10, H - 5);
        _post(2, 30, H - 4);
        _post(1, 70, H - 3);
        _create(H, 0);
        _assertRate(H, 30, H);
    }

    function testWeightedMedianTakesTheLowerEstimateOnATieAndHandlesTheMaximum() public {
        _gateway(1, 1, 2);
        _post(0, 10, H - 2);
        _post(1, 20, H - 2);
        _post(2, 30, H - 2);
        _create(H, 0);
        _assertRate(H, 20, H);

        for (uint256 v; v < 3; v++) {
            _post(v, type(uint32).max, 2 * H - 1);
        }
        _create(2 * H, 0);
        _assertRate(2 * H, type(uint32).max, 2 * H);
    }

    function testOnlyAValidatorOfTheCurrentConfigurationPostsANonZeroEstimate() public {
        _gateway(1, 1, 1);
        address other = vm.addr(999);
        vm.prank(other);
        vm.expectRevert(abi.encodeWithSelector(NotAuthorized.selector, other));
        gatewayDiamond.checkpointer().addFeeEstimate(5);

        vm.prank(vm.addr(100));
        vm.expectRevert(ZeroFeeEstimate.selector);
        gatewayDiamond.checkpointer().addFeeEstimate(0);
    }

    function testEstimatesCountOnlyAboveTwoThirdsOfThePower() public {
        // Exactly two thirds.
        _gateway(4, 1, 1);
        _post(0, 10, H - 1);
        _create(H, 0);
        _assertRate(H, 0, 0);

        // One power above two thirds.
        _post(0, 10, 2 * H - 1);
        _post(1, 30, 2 * H - 1);
        _create(2 * H, 0);
        _assertRate(2 * H, 10, 2 * H);
    }

    function testThePreviousCheckpointRateWhileTheEstimatesDoNotCount() public {
        _gateway(1, 1, 1);
        _post(0, 40, H - 1);
        _post(1, 40, H - 1);
        _post(2, 40, H - 1);
        _create(H, 0);
        _assertRate(H, 40, H);

        _post(0, 90, 2 * H - 1);
        _create(2 * H, 0);
        _assertRate(2 * H, 40, 2 * H);
    }

    function testTheFirstRateAppliesToTheEarlierCheckpointsWithoutOne() public {
        _gateway(1, 1, 1);
        for (uint256 i = 1; i <= 300; i++) {
            _create(i * H, 0);
        }
        _assertRate(H, 0, 0);

        _post(0, 42, 301 * H - 1);
        _post(1, 42, 301 * H - 1);
        _post(2, 42, 301 * H - 1);
        uint256 gasBefore = gasleft();
        _create(301 * H, 0);
        require(gasBefore - gasleft() < 2_000_000, "recording the first rate is bounded");
        for (uint256 i = 1; i <= 301; i++) {
            _assertRate(i * H, 42, 301 * H);
        }
    }

    function testRepeatedEstimatesDoNotAddPower() public {
        _gateway(1, 1, 1);
        for (uint256 height = H - 5; height < H; height++) {
            _post(0, 10, height);
        }
        _create(H, 0);
        _assertRate(H, 0, 0);
    }

    function testAnEstimateAtHReplacesThatValidatorsEarlierEstimate() public {
        _gateway(2, 2, 3);
        _post(0, 10, H - 5);
        _post(1, 20, H - 5);
        _post(2, 30, H - 5);
        _post(0, 90, H);
        _create(H, 0);
        _assertRate(H, 30, H);
    }

    function testARefusedZeroEstimatePreservesTheLatestEstimate() public {
        _gateway(1, 1, 1);
        _postAll(42, H - 5);
        vm.roll(H - 1);
        vm.expectRevert(ZeroFeeEstimate.selector);
        vm.prank(vm.addr(100));
        gatewayDiamond.checkpointer().addFeeEstimate(0);
        _create(H, 0);
        _assertRate(H, 42, H);
    }

    function testTheMedianUsesSubmittedPowerRatherThanTotalPower() public {
        _gateway(3, 2, 2);
        _post(0, 10, H - 1);
        _post(1, 20, H - 1);
        _create(H, 0);
        _assertRate(H, 10, H);
    }

    function testALateEstimateNeverRewritesAnExistingRate() public {
        _gateway(1, 1, 1);
        _postAll(40, H - 5);
        _create(H, 0);
        _postAll(90, H + 1);
        _assertRate(H, 40, H);
        _postAll(90, 2 * H - 1);
        _create(2 * H, 0);
        _assertRate(H, 40, H);
        _assertRate(2 * H, 90, 2 * H);
    }

    function testTheConfigurationThatSignsTheCheckpointGivesThePowers() public {
        _gateway(1, 1, 1);
        _post(0, 10, H - 1);
        _post(1, 20, H - 1);
        _post(2, 30, H - 1);
        // The configuration update of H raises validator 2 to 101.
        StakingChangeRequest[] memory changes = new StakingChangeRequest[](1);
        changes[0] = StakingChangeRequest({
            configurationNumber: 1,
            change: StakingChange({validator: vm.addr(300), op: StakingOperation.Deposit, payload: abi.encode(100)})
        });
        vm.startPrank(FilAddress.SYSTEM_ACTOR);
        gatewayDiamond.topDownFinalizer().storeValidatorChanges(changes);
        uint64 configurationNumber = gatewayDiamond.topDownFinalizer().applyFinalityChanges();
        vm.stopPrank();
        _create(H, configurationNumber);
        _assertRate(H, 20, H);

        // The next checkpoint is signed by the updated configuration.
        _post(0, 10, 2 * H - 1);
        _post(1, 20, 2 * H - 1);
        _post(2, 30, 2 * H - 1);
        _create(2 * H, 0);
        _assertRate(2 * H, 30, 2 * H);
    }

    function testOnlyAValidatorOfTheConfigurationThatSignsTheNextCheckpointPostsAnEstimate() public {
        _gateway(1, 1, 1);
        address joining = vm.addr(400);
        // The configuration update stored before H adds validator 3 with 100.
        StakingChangeRequest[] memory changes = new StakingChangeRequest[](1);
        changes[0] = StakingChangeRequest({
            configurationNumber: 1,
            change: StakingChange({validator: joining, op: StakingOperation.Deposit, payload: abi.encode(100)})
        });
        vm.roll(H - 2);
        vm.startPrank(FilAddress.SYSTEM_ACTOR);
        gatewayDiamond.topDownFinalizer().storeValidatorChanges(changes);
        vm.stopPrank();

        // Validator 3 is not in the configuration that signs the checkpoint of H.
        vm.roll(H - 1);
        vm.prank(joining);
        vm.expectRevert(abi.encodeWithSelector(NotAuthorized.selector, joining));
        gatewayDiamond.checkpointer().addFeeEstimate(50);
        _post(0, 10, H - 1);
        _post(1, 10, H - 1);
        _post(2, 10, H - 1);
        vm.startPrank(FilAddress.SYSTEM_ACTOR);
        uint64 configurationNumber = gatewayDiamond.topDownFinalizer().applyFinalityChanges();
        vm.stopPrank();
        _create(H, configurationNumber);
        _assertRate(H, 10, H);

        // The updated configuration signs the checkpoint of 2H.
        _post(3, 50, 2 * H - 1);
        _create(2 * H, 0);
        _assertRate(2 * H, 50, 2 * H);
    }

    function testAValidatorOnlyInThePreviousConfigurationPostsNoCountingEstimate() public {
        _gateway(1, 1, 1);
        // The configuration update of H removes validator 0.
        StakingChangeRequest[] memory changes = new StakingChangeRequest[](1);
        changes[0] = StakingChangeRequest({
            configurationNumber: 1,
            change: StakingChange({validator: vm.addr(100), op: StakingOperation.Withdraw, payload: abi.encode(1)})
        });
        vm.startPrank(FilAddress.SYSTEM_ACTOR);
        gatewayDiamond.topDownFinalizer().storeValidatorChanges(changes);
        uint64 configurationNumber = gatewayDiamond.topDownFinalizer().applyFinalityChanges();
        vm.stopPrank();
        _create(H, configurationNumber);

        _post(1, 10, 2 * H - 1);
        _post(2, 20, 2 * H - 1);
        // With the estimate of validator 0 the median would be 20, without it the lower estimate 10.
        vm.prank(vm.addr(100));
        try gatewayDiamond.checkpointer().addFeeEstimate(90) {} catch {}
        _create(2 * H, 0);
        _assertRate(2 * H, 10, 2 * H);
    }

    function testTheMedianFollowsTheDefinitionOfTheSpecification() public {
        for (uint256 round; round < 60; round++) {
            uint256 n = 1 + _random(round, 0, 0) % 12;
            // Few distinct estimates and powers in half of the rounds, for ties.
            uint256 range = round % 2 == 0 ? 4 : 1000;
            uint256[] memory powers = new uint256[](n);
            uint32[] memory estimates = new uint32[](n);
            uint256[] memory heights = new uint256[](n);
            for (uint256 i; i < n; i++) {
                powers[i] = 1 + (_random(round, i, 1) % range);
                // 0: no estimate; heights from H - 7 to H.
                estimates[i] = uint32(_random(round, i, 2) % (range + 1));
                heights[i] = H - 7 + (_random(round, i, 3) % 8);
            }
            _gatewayWith(powers, 18);
            for (uint256 i; i < n; i++) {
                if (estimates[i] != 0) _post(i, estimates[i], heights[i]);
            }
            _create(H, 0);
            uint32 expected = _specRate(H, powers, estimates, heights);
            _assertRate(H, expected, expected == 0 ? 0 : H);
        }
    }

    function testThePowerOfAValidatorIsItsWeightPerUnitOfPowerRoundedUp() public {
        // Power scale 15: one power per 1000 of weight, so powers 2, 1, 1.
        uint256[] memory weights = new uint256[](3);
        weights[0] = 1001;
        weights[1] = 1000;
        weights[2] = 1000;
        _gatewayWith(weights, 15);
        _post(0, 10, H - 1);
        _post(1, 20, H - 1);
        _post(2, 30, H - 1);
        _create(H, 0);
        // By weight, 1001 of 3001 would not hold half and give 20.
        _assertRate(H, 10, H);

        // Powers 1, 1, 2: validator 2 alone holds half of the power, which does not count, by weight it would.
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 2000;
        _gatewayWith(weights, 15);
        _post(2, 30, H - 1);
        _create(H, 0);
        _assertRate(H, 0, 0);
    }

    function testGasOfACheckpointWith350ValidatorsThatAllPostAnEstimate() public {
        uint256[2] memory ranges = [uint256(1000), type(uint32).max];
        for (uint256 r; r < ranges.length; r++) {
            uint256[] memory weights = new uint256[](350);
            for (uint256 i; i < 350; i++) {
                weights[i] = 1 + (_random(r, i, 1) % 1_000_000);
            }
            _gatewayWith(weights, 18);
            for (uint256 i; i < 350; i++) {
                _post(i, uint32(1 + (_random(r, i, 2) % ranges[r])), H - 1);
            }
            uint256 gas = _create(H, 0);
            emit log_named_uint(r == 0 ? "gas, estimates up to 1000" : "gas, estimates up to 2^32 - 1", gas);
            assertGt(gatewayDiamond.getter().getCheckpointFeeRate(H).rate, 0, "rate");
        }
    }

    /// @dev `r_h` by the definition of the specification, for the estimates posted at `heights` (0: none).
    function _specRate(uint256 h, uint256[] memory powers, uint32[] memory estimates, uint256[] memory heights)
        internal
        pure
        returns (uint32 rate)
    {
        uint256 total;
        uint256 included;
        bool[] memory counts = new bool[](powers.length);
        for (uint256 i; i < powers.length; i++) {
            total += powers[i];
            counts[i] = estimates[i] != 0 && heights[i] >= h - 5 && heights[i] <= h - 1;
            if (counts[i]) included += powers[i];
        }
        if (3 * included <= 2 * total) return 0;
        rate = type(uint32).max;
        for (uint256 i; i < powers.length; i++) {
            if (!counts[i]) continue;
            uint256 atMost;
            for (uint256 j; j < powers.length; j++) {
                if (counts[j] && estimates[j] <= estimates[i]) atMost += powers[j];
            }
            if (2 * atMost >= included && estimates[i] < rate) rate = estimates[i];
        }
    }

    function _random(uint256 round, uint256 i, uint256 kind) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(round, i, kind)));
    }

    /// @dev A gateway whose genesis configuration has the validators of keys 100, 200 and 300 with powers a, b, c.
    function _gateway(uint256 a, uint256 b, uint256 c) internal {
        uint256[] memory powers = new uint256[](3);
        (powers[0], powers[1], powers[2]) = (a, b, c);
        _gatewayWith(powers, 18);
    }

    /// @dev A gateway whose genesis configuration has the validators of keys 100, 200, ... with `weights`.
    function _gatewayWith(uint256[] memory weights, int8 powerScale) internal {
        GatewayDiamond.ConstructorParams memory params = defaultGatewayParams();
        params.powerScale = powerScale;
        if (weights.length > params.activeValidatorsLimit) params.activeValidatorsLimit = uint16(weights.length);
        params.genesisValidators = new Validator[](weights.length);
        for (uint256 i; i < weights.length; i++) {
            params.genesisValidators[i] = Validator({weight: weights[i], addr: vm.addr(100 * (i + 1)), metadata: ""});
        }
        gatewayDiamond = createGatewayDiamond(params);
    }

    function _post(uint256 validator, uint32 estimate, uint256 height) internal {
        vm.roll(height);
        vm.prank(vm.addr(100 * (validator + 1)));
        gatewayDiamond.checkpointer().addFeeEstimate(estimate);
    }

    function _postAll(uint32 estimate, uint256 height) internal {
        for (uint256 validator; validator < 3; validator++) {
            _post(validator, estimate, height);
        }
    }

    /// @dev Returns the gas of `createBottomUpCheckpoint`.
    function _create(uint256 height, uint64 nextConfigurationNumber) internal returns (uint256 gas) {
        vm.roll(height);
        BottomUpCheckpoint memory checkpoint = BottomUpCheckpoint({
            subnetID: gatewayDiamond.getter().getNetworkName(),
            blockHeight: height,
            blockHash: keccak256(abi.encode(height)),
            nextConfigurationNumber: nextConfigurationNumber,
            slashPreSignatureCount: 0,
            msgs: new IpcEnvelope[](0),
            activity: ActivityHelper.newCompressedActivityRollup(1, 3, bytes32(0))
        });
        // The membership of the checkpoint signatures does not enter the fee rate.
        vm.prank(FilAddress.SYSTEM_ACTOR);
        gas = gasleft();
        gatewayDiamond.checkpointer().createBottomUpCheckpoint(
            checkpoint,
            bytes32(0),
            1,
            ActivityHelper.dummyActivityRollup()
        );
        gas -= gasleft();
    }

    function _assertRate(uint256 height, uint32 expectedRate, uint256 expectedRecordingHeight) internal {
        CheckpointFeeRate memory rate = gatewayDiamond.getter().getCheckpointFeeRate(height);
        assertEq(rate.rate, expectedRate, "rate");
        assertEq(rate.recordedAt, expectedRecordingHeight, "recording height");
    }
}
