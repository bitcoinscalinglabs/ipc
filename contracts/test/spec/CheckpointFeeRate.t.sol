// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {IntegrationTestBase} from "../IntegrationTestBase.sol";
import {MerkleTreeHelper} from "../helpers/MerkleTreeHelper.sol";
import {ActivityHelper} from "../helpers/ActivityHelper.sol";
import {GatewayFacetsHelper} from "../helpers/GatewayFacetsHelper.sol";
import {GatewayDiamond} from "../../contracts/GatewayDiamond.sol";
import {BottomUpCheckpoint, IpcEnvelope} from "../../contracts/structs/CrossNet.sol";
import {CheckpointFeeRate} from "../../contracts/structs/Bitcoin.sol";
import {FilAddress} from "fevmate/contracts/utils/FilAddress.sol";

contract CheckpointFeeRateTest is IntegrationTestBase {
    using GatewayFacetsHelper for GatewayDiamond;

    struct Configuration {
        bytes32 root;
        bytes32[][] proofs;
        uint256[] keys;
        uint256[] powers;
        uint256 totalPower;
    }

    function testWeightedMedianHandlesEqualAndMaximumEstimates() public {
        uint32[3][4] memory estimates = [
            [uint32(17), uint32(17), uint32(17)],
            [type(uint32).max, type(uint32).max, type(uint32).max],
            [uint32(1), type(uint32).max, type(uint32).max],
            [type(uint32).max, uint32(1), type(uint32).max]
        ];
        uint32[4] memory expected = [uint32(17), type(uint32).max, type(uint32).max, type(uint32).max];
        Configuration memory configuration = _configuration(1, 1, 1);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();

        for (uint256 i; i < estimates.length; i++) {
            uint256 height = (2 * i + 1) * period;
            _create(height, configuration);
            for (uint256 j; j < 3; j++) {
                _sign(height, configuration, j, estimates[i][j]);
            }
            _create(height + period, configuration);
            _assertRate(height + period, expected[i], height + period);
        }
    }

    function testMedianUsesOnlyThePowerOfSubmittedEstimates() public {
        Configuration memory configuration = _configuration(4, 3, 3);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, configuration);
        _sign(period, configuration, 0, 7);
        _sign(period, configuration, 1, 90);

        _create(2 * period, configuration);

        _assertRate(2 * period, 7, 2 * period);
    }

    function testEstimatesAtExactlyTwoThirdsDoNotCount() public {
        uint256[3] memory units = [uint256(2), uint256(3), ((uint256(1) << 31) - 1) / 3];
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        for (uint256 i; i < units.length; i++) {
            uint256 snapshot = vm.snapshot();
            Configuration memory configuration = _configuration(2 * units[i], 1, units[i] - 1);
            _create(period, configuration);
            _sign(period, configuration, 0, 23);

            _create(2 * period, configuration);

            _assertRate(period, 0, 0);
            _assertRate(2 * period, 0, 0);
            assertTrue(vm.revertTo(snapshot));
        }
    }

    function testOnePowerAboveTwoThirdsCounts() public {
        uint256[3] memory units = [uint256(2), uint256(3), ((uint256(1) << 31) - 1) / 3];
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        for (uint256 i; i < units.length; i++) {
            uint256 snapshot = vm.snapshot();
            Configuration memory configuration = _configuration(2 * units[i], 1, units[i] - 1);
            _create(period, configuration);
            _sign(period, configuration, 0, 23);
            _sign(period, configuration, 1, 91);

            _create(2 * period, configuration);

            _assertRate(2 * period, 23, 2 * period);
            assertTrue(vm.revertTo(snapshot));
        }
    }

    function testNewerNonCountingCheckpointsDoNotHideOlderCountingEstimates() public {
        Configuration memory configuration = _configuration(3, 2, 1);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, configuration);
        _sign(period, configuration, 0, 11);
        _sign(period, configuration, 1, 11);
        _create(2 * period, configuration);
        _create(3 * period, configuration);
        _sign(3 * period, configuration, 0, 99);

        _create(4 * period, configuration);

        _assertRate(4 * period, 11, 4 * period);
    }

    function testLateEstimateDoesNotRewriteRecordedRates() public {
        Configuration memory configuration = _configuration(4, 3, 3);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, configuration);
        _sign(period, configuration, 0, 80);
        _sign(period, configuration, 1, 5);
        _create(2 * period, configuration);
        _assertRate(2 * period, 80, 2 * period);

        _sign(period, configuration, 2, 1);

        _assertRate(period, 80, 2 * period);
        _assertRate(2 * period, 80, 2 * period);
    }

    function testLaterCheckpointUsesLateEstimatesOfTheSelectedHeight() public {
        Configuration memory configuration = _configuration(4, 3, 3);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, configuration);
        _sign(period, configuration, 0, 80);
        _sign(period, configuration, 1, 5);
        _create(2 * period, configuration);
        _sign(period, configuration, 2, 1);

        _create(3 * period, configuration);

        _assertRate(3 * period, 5, 3 * period);
    }

    function testConfigurationChangeKeepsOriginalCountingThreshold() public {
        Configuration memory original = _configuration(6, 1, 2);
        Configuration memory replacement = _configuration(1, 1, 1);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, original);
        _sign(period, original, 0, 20);

        _create(2 * period, replacement);

        _assertRate(2 * period, 0, 0);
        _sign(period, original, 1, 70);
        _create(3 * period, replacement);
        _assertRate(3 * period, 20, 3 * period);
    }

    function testNewCheckpointMedianUsesItsOwnConfigurationPowers() public {
        Configuration memory original = _configuration(8, 1, 1);
        Configuration memory replacement = _configuration(1, 8, 1);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        _create(period, original);
        _sign(period, original, 0, 3);
        _create(2 * period, replacement);
        _assertRate(2 * period, 3, 2 * period);
        _sign(2 * period, replacement, 0, 4);
        _sign(2 * period, replacement, 1, 70);

        _create(3 * period, replacement);

        _assertRate(3 * period, 70, 3 * period);
    }

    function testFirstCountingEstimatesBackfillManyCheckpointsInOneSubnetBlock() public {
        Configuration memory configuration = _configuration(3, 2, 1);
        uint256 period = gatewayDiamond.getter().bottomUpCheckPeriod();
        uint256 earlierCount = 24;
        for (uint256 i = 1; i <= earlierCount; i++) {
            _create(i * period, configuration);
        }
        _sign(period, configuration, 0, 42);
        _sign(period, configuration, 1, 42);
        for (uint256 i = 1; i <= earlierCount; i++) {
            _assertRate(i * period, 0, 0);
        }

        uint256 recordingHeight = (earlierCount + 1) * period;
        _create(recordingHeight, configuration);

        for (uint256 i = 1; i <= earlierCount + 1; i++) {
            _assertRate(i * period, 42, recordingHeight);
        }
    }

    function _configuration(uint256 a, uint256 b, uint256 c) internal returns (Configuration memory configuration) {
        configuration.powers = new uint256[](3);
        configuration.powers[0] = a;
        configuration.powers[1] = b;
        configuration.powers[2] = c;
        configuration.keys = new uint256[](3);
        address[] memory validators = new address[](3);
        for (uint256 i; i < 3; i++) {
            configuration.keys[i] = 100 * (i + 1);
            validators[i] = vm.addr(configuration.keys[i]);
            configuration.totalPower += configuration.powers[i];
        }
        (configuration.root, configuration.proofs) =
            MerkleTreeHelper.createMerkleProofsForValidators(validators, configuration.powers);
    }

    function _checkpoint(uint256 height) internal view returns (BottomUpCheckpoint memory) {
        return BottomUpCheckpoint({
            subnetID: gatewayDiamond.getter().getNetworkName(),
            blockHeight: height,
            blockHash: keccak256(abi.encode(height)),
            nextConfigurationNumber: 1,
            slashPreSignatureCount: 0,
            msgs: new IpcEnvelope[](0),
            activity: ActivityHelper.newCompressedActivityRollup(1, 3, bytes32(0))
        });
    }

    function _create(uint256 height, Configuration memory configuration) internal {
        vm.roll(height);
        BottomUpCheckpoint memory checkpoint = _checkpoint(height);
        vm.prank(FilAddress.SYSTEM_ACTOR);
        gatewayDiamond.checkpointer()
            .createBottomUpCheckpoint(
                checkpoint, configuration.root, configuration.totalPower, ActivityHelper.dummyActivityRollup()
            );
    }

    function _sign(uint256 height, Configuration memory configuration, uint256 validator, uint32 estimate) internal {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(configuration.keys[validator], keccak256(abi.encode(_checkpoint(height))));
        vm.prank(vm.addr(configuration.keys[validator]));
        gatewayDiamond.checkpointer()
            .addCheckpointSignature(
                height,
                configuration.proofs[validator],
                configuration.powers[validator],
                abi.encodePacked(r, s, v),
                estimate
            );
    }

    function _assertRate(uint256 height, uint32 expectedRate, uint256 expectedRecordingHeight) internal {
        CheckpointFeeRate memory rate = gatewayDiamond.getter().getCheckpointFeeRate(height);
        assertEq(uint256(rate.rate), uint256(expectedRate));
        assertEq(rate.recordedAt, expectedRecordingHeight);
    }
}
