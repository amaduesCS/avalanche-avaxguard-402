// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockUSDC3009} from "../src/MockUSDC3009.sol";
import {AvaxGuardPolicyVault} from "../src/AvaxGuardPolicyVault.sol";

contract AvaxGuard402Test is Test {
    MockUSDC3009 internal usdc;
    AvaxGuardPolicyVault internal vault;

    uint256 internal ownerPk = 0xA11CE;
    uint256 internal guardianPk = 0xB0B01;
    uint256 internal agentPk = 0xA6E17;
    uint256 internal attackerPk = 0xBAD01;

    address internal owner;
    address internal guardian;
    address internal agent;
    address internal attacker;
    address internal merchant = address(0x4020001);
    address internal rogueMerchant = address(0xDEAD402);
    address internal relayer = address(0xFE1A701);
    address internal coldWallet = address(0xC01D001);

    // Avalanche C-Chain & sample L1 BlockchainID hashes (Warp/ICM identifiers)
    bytes32 internal constant CCHAIN_SUBNET_ID = keccak256("AVALANCHE_C_CHAIN_43114");
    bytes32 internal constant AI_L1_SUBNET_ID = keccak256("AVALANCHE_AGENT_L1_ICM");
    bytes32 internal constant ROGUE_SUBNET_ID = keccak256("UNTRUSTED_SUBNET_999");
    bytes32 internal constant SAMPLE_RESOURCE = keccak256("POST https://inference.avax.tools/v1/x402/reason");

    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 internal constant PER_TX_CAP = 10_000_000; // $10.00 USDC (6 decimals)
    uint256 internal constant ROLLING_24H_CAP = 50_000_000; // $50.00 USDC
    uint256 internal constant INITIAL_VAULT_USDC = 500_000_000; // $500.00 USDC

    function setUp() public {
        vm.chainId(43114);
        vm.warp(1_766_550_000); // Realistic Dec 2026 Unix timestamp

        owner = vm.addr(ownerPk);
        guardian = vm.addr(guardianPk);
        agent = vm.addr(agentPk);
        attacker = vm.addr(attackerPk);

        usdc = new MockUSDC3009();
        vault = new AvaxGuardPolicyVault(address(usdc), owner, guardian);

        usdc.mint(owner, 2_000_000_000); // $2,000 USDC

        vm.startPrank(owner);
        usdc.approve(address(vault), INITIAL_VAULT_USDC);
        vault.deposit(INITIAL_VAULT_USDC);

        vault.setAgentPolicy(
            agent,
            true,
            PER_TX_CAP,
            ROLLING_24H_CAP,
            uint64(block.timestamp + 30 days),
            true,
            true
        );
        vault.setMerchantAllowlist(agent, merchant, true);
        vault.setChainSubnetAllowlist(agent, CCHAIN_SUBNET_ID, true);
        vault.setChainSubnetAllowlist(agent, AI_L1_SUBNET_ID, true);
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // Signing Helpers
    // -------------------------------------------------------------------------

    function _buildAuth(
        address _merchant,
        uint256 _amount,
        bytes32 _nonce,
        uint256 _validAfter,
        uint256 _validBefore,
        bytes32 _subnetId
    ) internal view returns (AvaxGuardPolicyVault.X402Authorization memory) {
        return AvaxGuardPolicyVault.X402Authorization({
            agent: agent,
            merchant: _merchant,
            amount: _amount,
            validAfter: _validAfter,
            validBefore: _validBefore,
            nonce: _nonce,
            resourceHash: SAMPLE_RESOURCE,
            targetSubnetId: _subnetId
        });
    }

    function _signX402(uint256 signerPk, AvaxGuardPolicyVault.X402Authorization memory auth)
        internal
        view
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        bytes32 digest = vault.computeX402Digest(auth);
        (v, r, s) = vm.sign(signerPk, digest);
    }

    function _signUSDCTransferAuth(
        uint256 signerPk,
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(usdc.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), from, to, value, validAfter, validBefore, nonce)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        (v, r, s) = vm.sign(signerPk, digest);
    }

    function _signUSDCReceiveAuth(
        uint256 signerPk,
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(usdc.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(), from, to, value, validAfter, validBefore, nonce)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        (v, r, s) = vm.sign(signerPk, digest);
    }

    // -------------------------------------------------------------------------
    // 1. Authentic Avalanche C-Chain USDC EIP-3009 Compatibility Tests
    // -------------------------------------------------------------------------

    function test_DomainSeparatorMatchesAuthenticAvalancheCChainUSDC() public view {
        // Verify exact EIP-712 domain separator of Circle's live Avalanche C-Chain USDC:
        // 0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E (chainId 43114, name "USD Coin", version "2")
        address liveCChainUSDC = 0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E;
        bytes32 expectedLiveDomainSeparator =
            0xbbea200329a938bc3438984a49cb0732e66d66d7bd59c127abacc1710e77f7b3;

        bytes32 computed = keccak256(
            abi.encode(
                usdc.EIP712_DOMAIN_TYPEHASH(),
                keccak256(bytes(usdc.name())),
                keccak256(bytes(usdc.version())),
                uint256(43114),
                liveCChainUSDC
            )
        );
        assertEq(computed, expectedLiveDomainSeparator, "Domain separator must match live C-Chain USDC");
        assertEq(usdc.decimals(), 6);
    }

    function test_MockUSDC3009TransferWithAuthorization() public {
        bytes32 nonce = keccak256("eip3009-transfer-1");
        uint256 validAfter = block.timestamp - 10;
        uint256 validBefore = block.timestamp + 300;
        uint256 amount = 25_000_000;

        (uint8 v, bytes32 r, bytes32 s) =
            _signUSDCTransferAuth(ownerPk, owner, merchant, amount, validAfter, validBefore, nonce);

        vm.prank(relayer);
        usdc.transferWithAuthorization(owner, merchant, amount, validAfter, validBefore, nonce, v, r, s);

        assertEq(usdc.balanceOf(merchant), amount);
        assertTrue(usdc.authorizationState(owner, nonce));

        // Replay must revert
        vm.prank(relayer);
        vm.expectRevert(MockUSDC3009.AuthorizationAlreadyUsed.selector);
        usdc.transferWithAuthorization(owner, merchant, amount, validAfter, validBefore, nonce, v, r, s);
    }

    function test_MockUSDC3009CancelAuthorization() public {
        bytes32 nonce = keccak256("eip3009-cancel-1");
        bytes32 structHash = keccak256(abi.encode(usdc.CANCEL_AUTHORIZATION_TYPEHASH(), owner, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerPk, digest);

        vm.prank(relayer);
        usdc.cancelAuthorization(owner, nonce, v, r, s);
        assertTrue(usdc.authorizationState(owner, nonce));

        (uint8 tv, bytes32 tr, bytes32 ts) = _signUSDCTransferAuth(
            ownerPk, owner, merchant, 1_000_000, block.timestamp - 5, block.timestamp + 60, nonce
        );
        vm.expectRevert(MockUSDC3009.AuthorizationAlreadyUsed.selector);
        usdc.transferWithAuthorization(
            owner, merchant, 1_000_000, block.timestamp - 5, block.timestamp + 60, nonce, tv, tr, ts
        );
    }

    function test_DepositWithEIP3009AuthorizationGasless() public {
        bytes32 nonce = keccak256("gasless-deposit-1");
        uint256 topUp = 100_000_000; // $100 USDC
        uint256 validAfter = block.timestamp - 10;
        uint256 validBefore = block.timestamp + 600;

        (uint8 v, bytes32 r, bytes32 s) =
            _signUSDCReceiveAuth(ownerPk, owner, address(vault), topUp, validAfter, validBefore, nonce);

        uint256 vaultBefore = usdc.balanceOf(address(vault));
        vm.prank(relayer); // Relayer pays AVAX gas; owner needed zero ERC-20 approve()
        vault.depositWithAuthorization(owner, topUp, validAfter, validBefore, nonce, v, r, s);

        assertEq(usdc.balanceOf(address(vault)), vaultBefore + topUp);
        assertTrue(usdc.authorizationState(owner, nonce));
    }

    // -------------------------------------------------------------------------
    // 2. Core x402 Settlement & End-to-End EIP-3009 Tests
    // -------------------------------------------------------------------------

    function test_SafeGaslessX402SettlementAndWarpReceipt() public {
        bytes32 nonce = keccak256("x402-safe-1");
        uint256 amount = 4_500_000; // $4.50 USDC
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, amount, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);

        (bool allowed, uint16 reasonCode, uint256 remainingBefore) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertTrue(allowed);
        assertEq(reasonCode, vault.REASON_OK());
        assertEq(remainingBefore, ROLLING_24H_CAP);

        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        vm.prank(relayer);
        bytes32 receiptHash = vault.settleX402Authorization(auth, v, r, s);

        assertEq(usdc.balanceOf(merchant), amount);
        assertEq(usdc.balanceOf(address(vault)), INITIAL_VAULT_USDC - amount);
        assertTrue(vault.usedNonces(agent, nonce));
        assertTrue(vault.warpReceipts(receiptHash));
        assertEq(vault.getRolling24hSpent(agent), amount);
    }

    function test_AtomicSettleWithUSDC3009EndToEnd() public {
        bytes32 x402Nonce = keccak256("x402-atomic-3009");
        bytes32 usdcNonce = keccak256("usdc-atomic-3009");
        uint256 amount = 7_500_000; // $7.50 USDC

        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, amount, x402Nonce, block.timestamp - 5, block.timestamp + 300, AI_L1_SUBNET_ID);

        (uint8 av, bytes32 ar, bytes32 asig) = _signX402(agentPk, auth);
        (uint8 uv, bytes32 ur, bytes32 usig) = _signUSDCReceiveAuth(
            ownerPk, owner, address(vault), amount, block.timestamp - 5, block.timestamp + 300, usdcNonce
        );

        uint256 ownerBefore = usdc.balanceOf(owner);
        uint256 vaultBefore = usdc.balanceOf(address(vault));

        vm.prank(relayer);
        bytes32 receiptHash = vault.settleWithUSDC3009(
            auth,
            av,
            ar,
            asig,
            owner,
            block.timestamp - 5,
            block.timestamp + 300,
            usdcNonce,
            uv,
            ur,
            usig
        );

        assertEq(usdc.balanceOf(owner), ownerBefore - amount);
        assertEq(usdc.balanceOf(merchant), amount);
        assertEq(usdc.balanceOf(address(vault)), vaultBefore); // Vault balance net unchanged
        assertTrue(vault.warpReceipts(receiptHash));
    }

    // -------------------------------------------------------------------------
    // 3. Replay, Expiry & Prompt-Injection Firewall Tests
    // -------------------------------------------------------------------------

    function test_RejectReplayNonce() public {
        bytes32 nonce = keccak256("x402-replay-nonce");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 2_000_000, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        vm.prank(relayer);
        vault.settleX402Authorization(auth, v, r, s);

        (bool allowed, uint16 reasonCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_NONCE_REPLAYED());

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_NONCE_REPLAYED()));
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectExpiredAuthorization() public {
        bytes32 nonce = keccak256("x402-expired");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 3_000_000, nonce, block.timestamp - 600, block.timestamp - 1, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        (bool allowed, uint16 reasonCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_AUTH_EXPIRED());

        vm.expectRevert(abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_AUTH_EXPIRED()));
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectNotYetValidAuthorization() public {
        bytes32 nonce = keccak256("x402-future");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 3_000_000, nonce, block.timestamp + 120, block.timestamp + 600, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        vm.expectRevert(
            abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_AUTH_NOT_YET_VALID())
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectExpiredAgentPolicy() public {
        uint256 expiredTs = vm.getBlockTimestamp() + 31 days;
        vm.warp(expiredTs);
        bytes32 nonce = keccak256("x402-policy-expired");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 1_000_000, nonce, expiredTs - 5, expiredTs + 60, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        vm.expectRevert(
            abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_POLICY_EXPIRED())
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectPromptInjectionOverspendExceedsPerTxCap() public {
        bytes32 nonce = keccak256("prompt-injection-overspend");
        uint256 maliciousAmount = 45_000_000; // $45 > $10 perTxCap
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, maliciousAmount, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        (bool allowed, uint16 reasonCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_PER_TX_CAP_EXCEEDED());

        vm.expectRevert(
            abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_PER_TX_CAP_EXCEEDED())
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectRogueUnlistedMerchant() public {
        bytes32 nonce = keccak256("prompt-injection-rogue-merchant");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(rogueMerchant, 5_000_000, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        (bool allowed, uint16 reasonCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_MERCHANT_NOT_ALLOWLISTED());

        vm.expectRevert(
            abi.encodeWithSelector(
                AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_MERCHANT_NOT_ALLOWLISTED()
            )
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_RejectDisallowedAvalancheSubnet() public {
        bytes32 nonce = keccak256("rogue-subnet");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 5_000_000, nonce, block.timestamp - 5, block.timestamp + 300, ROGUE_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        vm.expectRevert(
            abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_SUBNET_NOT_ALLOWLISTED())
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    // -------------------------------------------------------------------------
    // 4. Rolling 24h Window Exhaustion, Sliding Reset & Boundary Safety
    // -------------------------------------------------------------------------

    function test_Rolling24hCapExhaustionAnd24hReset() public {
        // 5 transactions of $10.00 = $50.00 rolling 24h cap exhausted
        for (uint256 i = 0; i < 5; ++i) {
            bytes32 nonce = keccak256(abi.encodePacked("roll-tx-", i));
            AvaxGuardPolicyVault.X402Authorization memory auth =
                _buildAuth(merchant, PER_TX_CAP, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
            (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
            vault.settleX402Authorization(auth, v, r, s);
        }

        assertEq(vault.getRolling24hSpent(agent), ROLLING_24H_CAP);

        // 6th tx of $1 must be blocked
        bytes32 blockedNonce = keccak256("roll-tx-blocked");
        AvaxGuardPolicyVault.X402Authorization memory blocked = _buildAuth(
            merchant, 1_000_000, blockedNonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID
        );
        (uint8 bv, bytes32 br, bytes32 bs) = _signX402(agentPk, blocked);

        (bool allowed, uint16 reasonCode, uint256 rem) = vault.simulatePolicyCheck(
            blocked.agent,
            blocked.merchant,
            blocked.amount,
            blocked.nonce,
            blocked.validAfter,
            blocked.validBefore,
            blocked.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_ROLLING_24H_CAP_EXCEEDED());
        assertEq(rem, 0);

        vm.expectRevert(
            abi.encodeWithSelector(
                AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_ROLLING_24H_CAP_EXCEEDED()
            )
        );
        vault.settleX402Authorization(blocked, bv, br, bs);

        // Warp +24 hours -> window resets cleanly
        uint256 afterResetTs = vm.getBlockTimestamp() + 24 hours;
        vm.warp(afterResetTs);
        assertEq(vault.getRolling24hSpent(agent), 0);

        bytes32 resetNonce = keccak256("roll-tx-after-24h");
        AvaxGuardPolicyVault.X402Authorization memory postReset = _buildAuth(
            merchant, 8_000_000, resetNonce, afterResetTs - 5, afterResetTs + 300, CCHAIN_SUBNET_ID
        );
        (uint8 rv, bytes32 rr, bytes32 rs) = _signX402(agentPk, postReset);
        vault.settleX402Authorization(postReset, rv, rr, rs);
        assertEq(vault.getRolling24hSpent(agent), 8_000_000);
    }

    function test_Sliding24hWindowPreventsBoundaryBurstAttack() public {
        uint256 t0 = vm.getBlockTimestamp();
        // Hour 0: spend 3 x $10 = $30
        for (uint256 i = 0; i < 3; ++i) {
            bytes32 nonce = keccak256(abi.encodePacked("slide-h0-", i));
            AvaxGuardPolicyVault.X402Authorization memory auth =
                _buildAuth(merchant, 10_000_000, nonce, t0 - 5, t0 + 300, CCHAIN_SUBNET_ID);
            (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
            vault.settleX402Authorization(auth, v, r, s);
        }

        // Hour +20: spend 2 x $10 = $20 (total $50)
        uint256 t20 = t0 + 20 hours;
        vm.warp(t20);
        for (uint256 i = 0; i < 2; ++i) {
            bytes32 nonce = keccak256(abi.encodePacked("slide-h20-", i));
            AvaxGuardPolicyVault.X402Authorization memory auth =
                _buildAuth(merchant, 10_000_000, nonce, t20 - 5, t20 + 300, CCHAIN_SUBNET_ID);
            (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
            vault.settleX402Authorization(auth, v, r, s);
        }
        assertEq(vault.getRolling24hSpent(agent), 50_000_000);

        // Hour +24 (only +4h after hour 20): Hour 0 ($30) expires, Hour 20 ($20) STILL ACTIVE!
        uint256 t24 = t0 + 24 hours;
        vm.warp(t24);
        assertEq(vault.getRolling24hSpent(agent), 20_000_000);

        // Agent can spend $30 more (3 x $10), NOT $50 (boundary burst blocked!)
        for (uint256 i = 0; i < 3; ++i) {
            bytes32 nonce = keccak256(abi.encodePacked("slide-h24-", i));
            AvaxGuardPolicyVault.X402Authorization memory auth =
                _buildAuth(merchant, 10_000_000, nonce, t24 - 5, t24 + 300, CCHAIN_SUBNET_ID);
            (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
            vault.settleX402Authorization(auth, v, r, s);
        }

        (bool allowed, uint16 reasonCode, uint256 rem) = vault.simulatePolicyCheck(
            agent, merchant, 1_000_000, keccak256("burst-blocked"), t24 - 5, t24 + 60, CCHAIN_SUBNET_ID
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_ROLLING_24H_CAP_EXCEEDED());
        assertEq(rem, 0);
    }

    // -------------------------------------------------------------------------
    // 5. Guardian 1-TX Freeze & Owner Cold Evacuation Role Separation
    // -------------------------------------------------------------------------

    function test_GuardianInstantFreezeBlocksSettlements() public {
        vm.prank(guardian);
        vault.emergencyPause("Anomalous x402 burst detected");
        assertTrue(vault.paused());

        bytes32 nonce = keccak256("paused-tx");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 1_000_000, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        (bool allowed, uint16 reasonCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        assertFalse(allowed);
        assertEq(reasonCode, vault.REASON_VAULT_PAUSED());

        vm.expectRevert(
            abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, vault.REASON_VAULT_PAUSED())
        );
        vault.settleX402Authorization(auth, v, r, s);
    }

    function test_GuardianCannotUnpauseOrModifyPolicyOrEvacuate() public {
        vm.prank(guardian);
        vault.emergencyPause("Guardian freeze");

        vm.startPrank(guardian);
        vm.expectRevert(AvaxGuardPolicyVault.UnauthorizedOwner.selector);
        vault.unpause();

        vm.expectRevert(AvaxGuardPolicyVault.UnauthorizedOwner.selector);
        vault.coldEvacuate(attacker);

        vm.expectRevert(AvaxGuardPolicyVault.UnauthorizedOwner.selector);
        vault.setAgentPolicy(agent, true, 999_000_000, 999_000_000, 0, false, false);
        vm.stopPrank();
    }

    function test_OwnerColdEvacuateWorksWhilePausedAndUnpauseRestores() public {
        vm.prank(guardian);
        vault.emergencyPause("Suspected agent key leak");

        vm.prank(owner);
        uint256 swept = vault.coldEvacuate(coldWallet);
        assertEq(swept, INITIAL_VAULT_USDC);
        assertEq(usdc.balanceOf(coldWallet), INITIAL_VAULT_USDC);
        assertEq(usdc.balanceOf(address(vault)), 0);

        // Owner re-funds and unpauses after incident resolution
        vm.startPrank(owner);
        usdc.approve(address(vault), 20_000_000);
        vault.deposit(20_000_000);
        vault.unpause();
        vm.stopPrank();

        assertFalse(vault.paused());

        bytes32 nonce = keccak256("post-recovery-tx");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 2_500_000, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
        vault.settleX402Authorization(auth, v, r, s);
        assertEq(usdc.balanceOf(merchant), 2_500_000);
    }

    function test_TwoStepOwnershipTransferAndGuardianRotation() public {
        address newOwner = address(0x9991);
        address newGuardian = address(0x9992);

        vm.prank(owner);
        vault.transferOwnership(newOwner);
        assertEq(vault.pendingOwner(), newOwner);

        vm.prank(attacker);
        vm.expectRevert(AvaxGuardPolicyVault.UnauthorizedPendingOwner.selector);
        vault.acceptOwnership();

        vm.prank(newOwner);
        vault.acceptOwnership();
        assertEq(vault.owner(), newOwner);

        vm.prank(newOwner);
        vault.setGuardian(newGuardian);
        assertEq(vault.guardian(), newGuardian);
    }

    // -------------------------------------------------------------------------
    // 6. Signature Security & Non-Reverting Pre-Flight Coverage
    // -------------------------------------------------------------------------

    function test_RejectInvalidAndMalleableSignatures() public {
        bytes32 nonce = keccak256("sig-test");
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, 2_000_000, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);

        // Wrong signer
        (uint8 wv, bytes32 wr, bytes32 ws) = _signX402(attackerPk, auth);
        vm.expectRevert(AvaxGuardPolicyVault.InvalidSignature.selector);
        vault.settleX402Authorization(auth, wv, wr, ws);

        // Malleable high-s signature from valid signer
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        vm.expectRevert(AvaxGuardPolicyVault.InvalidSignature.selector);
        vault.settleX402Authorization(auth, flippedV, r, highS);
    }

    function test_SimulatePolicyCheckNeverRevertsAcrossAllErrorStates() public {
        // Inactive agent
        (bool ok1, uint16 code1,) = vault.simulatePolicyCheck(
            attacker, merchant, 1_000_000, keccak256("n1"), block.timestamp - 1, block.timestamp + 60, CCHAIN_SUBNET_ID
        );
        assertFalse(ok1);
        assertEq(code1, vault.REASON_POLICY_INACTIVE());

        // Zero amount
        (bool ok2, uint16 code2,) = vault.simulatePolicyCheck(
            agent, merchant, 0, keccak256("n2"), block.timestamp - 1, block.timestamp + 60, CCHAIN_SUBNET_ID
        );
        assertFalse(ok2);
        assertEq(code2, vault.REASON_ZERO_AMOUNT());

        // Zero merchant
        (bool ok3, uint16 code3,) = vault.simulatePolicyCheck(
            agent, address(0), 1_000_000, keccak256("n3"), block.timestamp - 1, block.timestamp + 60, CCHAIN_SUBNET_ID
        );
        assertFalse(ok3);
        assertEq(code3, vault.REASON_ZERO_MERCHANT());

        // Insufficient vault balance
        vm.prank(owner);
        vault.coldEvacuate(coldWallet);
        (bool ok4, uint16 code4,) = vault.simulatePolicyCheck(
            agent, merchant, 1_000_000, keccak256("n4"), block.timestamp - 1, block.timestamp + 60, CCHAIN_SUBNET_ID
        );
        assertFalse(ok4);
        assertEq(code4, vault.REASON_INSUFFICIENT_VAULT_BALANCE());
    }

    // -------------------------------------------------------------------------
    // 7. Fuzz Tests (256 runs each)
    // -------------------------------------------------------------------------

    function testFuzz_Rolling24hCapNeverExceeded(
        uint64 rawAmt1,
        uint64 rawAmt2,
        uint64 rawAmt3,
        uint32 dt1,
        uint32 dt2
    ) public {
        uint256[3] memory amts = [
            bound(uint256(rawAmt1), 1, PER_TX_CAP),
            bound(uint256(rawAmt2), 1, PER_TX_CAP),
            bound(uint256(rawAmt3), 1, PER_TX_CAP)
        ];
        uint256[3] memory deltas = [uint256(0), bound(uint256(dt1), 0, 12 hours), bound(uint256(dt2), 0, 12 hours)];

        // Configure tighter 24h cap so fuzz reliably exercises both allowed & blocked branches
        uint256 tightCap = 15_000_000; // $15 rolling cap with $10 per-tx cap
        vm.prank(owner);
        vault.setAgentPolicy(agent, true, PER_TX_CAP, tightCap, 0, true, true);

        uint256 curTs = vm.getBlockTimestamp();
        for (uint256 i = 0; i < 3; ++i) {
            if (deltas[i] > 0) {
                curTs += deltas[i];
                vm.warp(curTs);
            }
            bytes32 nonce = keccak256(abi.encodePacked("fuzz-roll-", i, amts[i], curTs));
            AvaxGuardPolicyVault.X402Authorization memory auth = _buildAuth(
                merchant, amts[i], nonce, curTs - 1, curTs + 600, CCHAIN_SUBNET_ID
            );
            (bool simAllowed, uint16 simCode,) = vault.simulatePolicyCheck(
                auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
            );
            (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

            if (simAllowed) {
                vault.settleX402Authorization(auth, v, r, s);
                assertLe(vault.getRolling24hSpent(agent), tightCap, "Rolling 24h cap invariant violated");
            } else {
                assertEq(simCode, vault.REASON_ROLLING_24H_CAP_EXCEEDED());
                vm.expectRevert(abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, simCode));
                vault.settleX402Authorization(auth, v, r, s);
            }
        }
    }

    function testFuzz_GaslessEIP3009VaultDepositAndSettle(
        uint64 rawDeposit,
        uint64 rawSettle,
        bytes32 usdcNonce,
        bytes32 x402Nonce
    ) public {
        uint256 depositAmt = bound(uint256(rawDeposit), 1_000_000, 100_000_000);
        uint256 settleAmt = bound(uint256(rawSettle), 1, PER_TX_CAP);

        // Drain vault first so settlement strictly depends on the EIP-3009 gasless deposit
        vm.prank(owner);
        vault.coldEvacuate(coldWallet);
        usdc.mint(owner, depositAmt);

        (uint8 uv, bytes32 ur, bytes32 us) = _signUSDCReceiveAuth(
            ownerPk, owner, address(vault), depositAmt, block.timestamp - 5, block.timestamp + 300, usdcNonce
        );
        vm.prank(relayer);
        vault.depositWithAuthorization(owner, depositAmt, block.timestamp - 5, block.timestamp + 300, usdcNonce, uv, ur, us);
        assertEq(usdc.balanceOf(address(vault)), depositAmt);

        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, settleAmt, x402Nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);
        (bool simAllowed, uint16 simCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        (uint8 av, bytes32 ar, bytes32 asig) = _signX402(agentPk, auth);

        if (settleAmt <= depositAmt) {
            assertTrue(simAllowed);
            vault.settleX402Authorization(auth, av, ar, asig);
            assertEq(usdc.balanceOf(merchant), settleAmt);
            assertEq(usdc.balanceOf(address(vault)), depositAmt - settleAmt);
        } else {
            assertFalse(simAllowed);
            assertEq(simCode, vault.REASON_INSUFFICIENT_VAULT_BALANCE());
            vm.expectRevert(abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, simCode));
            vault.settleX402Authorization(auth, av, ar, asig);
        }
    }

    function testFuzz_PerTxAndBalanceGuards(uint64 rawCap, uint64 rawAmount) public {
        uint256 cap = bound(uint256(rawCap), 1, 200_000_000);
        uint256 amount = bound(uint256(rawAmount), 1, 250_000_000);

        vm.prank(owner);
        vault.setAgentPolicy(agent, true, cap, cap * 2, 0, true, true);

        bytes32 nonce = keccak256(abi.encodePacked("fuzz-cap-", cap, amount));
        AvaxGuardPolicyVault.X402Authorization memory auth =
            _buildAuth(merchant, amount, nonce, block.timestamp - 5, block.timestamp + 300, CCHAIN_SUBNET_ID);

        (bool simAllowed, uint16 simCode,) = vault.simulatePolicyCheck(
            auth.agent, auth.merchant, auth.amount, auth.nonce, auth.validAfter, auth.validBefore, auth.targetSubnetId
        );
        (uint8 v, bytes32 r, bytes32 s) = _signX402(agentPk, auth);

        if (amount > cap) {
            assertFalse(simAllowed);
            assertEq(simCode, vault.REASON_PER_TX_CAP_EXCEEDED());
            vm.expectRevert(abi.encodeWithSelector(AvaxGuardPolicyVault.PolicyViolation.selector, simCode));
            vault.settleX402Authorization(auth, v, r, s);
        } else {
            assertTrue(simAllowed);
            assertEq(simCode, vault.REASON_OK());
            vault.settleX402Authorization(auth, v, r, s);
            assertEq(usdc.balanceOf(merchant), amount);
        }
    }
}
