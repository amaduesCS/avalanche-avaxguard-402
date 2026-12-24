// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {AvaxGuardPolicyVault} from "../src/AvaxGuardPolicyVault.sol";

/// @title DeployAvaxGuard402
/// @notice Deterministic deployment script for Avalanche C-Chain (43114) and Fuji Testnet (43113).
/// @dev Uses Circle's native USDC addresses by default:
///      - Avalanche C-Chain (43114): 0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E
///      - Avalanche Fuji    (43113): 0x5425890298aed601595a70AB815c96711a31Bc65
contract DeployAvaxGuard402 is Script {
    address public constant AVAX_CCHAIN_USDC = 0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E;
    address public constant AVAX_FUJI_USDC = 0x5425890298aed601595a70AB815c96711a31Bc65;

    function run() external returns (AvaxGuardPolicyVault vault) {
        address owner = vm.envAddress("AVAXGUARD_OWNER");
        address guardian = vm.envAddress("AVAXGUARD_GUARDIAN");
        address usdcAddr = vm.envOr("AVAXGUARD_USDC", _defaultUsdcForChain(block.chainid));

        vm.startBroadcast();
        vault = new AvaxGuardPolicyVault(usdcAddr, owner, guardian);
        vm.stopBroadcast();

        console2.log("AvaxGuardPolicyVault deployed:", address(vault));
        console2.log("Chain ID:", block.chainid);
        console2.log("USDC token:", usdcAddr);
        console2.log("Owner:", owner);
        console2.log("Guardian:", guardian);
    }

    function _defaultUsdcForChain(uint256 chainId) internal pure returns (address) {
        if (chainId == 43114) return AVAX_CCHAIN_USDC;
        if (chainId == 43113) return AVAX_FUJI_USDC;
        revert("Unsupported chainId: set AVAXGUARD_USDC explicitly");
    }
}
