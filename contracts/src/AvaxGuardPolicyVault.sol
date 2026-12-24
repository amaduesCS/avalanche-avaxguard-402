// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IUSDC3009} from "./interfaces/IUSDC3009.sol";

/// @title AvaxGuardPolicyVault
/// @notice Non-custodial EIP-3009 + HTTP 402 (x402) AI Agent Spend Policy Firewall
///         engineered natively for Avalanche C-Chain (43114), Fuji Testnet (43113),
///         and Avalanche Warp / ICM cross-L1 policy receipts.
/// @dev Enforces strict role separation:
///      - `owner`: Configures policies, allowlists, funds/withdraws vault, unpauses, and executes
///        emergency cold-wallet evacuation (even while paused).
///      - `guardian`: Can execute a 1-tx emergency freeze (`emergencyPause`) upon anomaly or prompt
///        injection detection, but can NEVER unpause, alter policies, or move USDC.
contract AvaxGuardPolicyVault {
    // -------------------------------------------------------------------------
    // Constants & EIP-712 Type Hashes
    // -------------------------------------------------------------------------

    string public constant DOMAIN_NAME = "AvaxGuard402";
    string public constant DOMAIN_VERSION = "1";

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant X402_AUTHORIZATION_TYPEHASH = keccak256(
        "X402Authorization(address agent,address merchant,uint256 amount,uint256 validAfter,uint256 validBefore,bytes32 nonce,bytes32 resourceHash,bytes32 targetSubnetId)"
    );

    bytes32 public constant WARP_RECEIPT_TAG = keccak256("AVAXGUARD_402_WARP_ICM_RECEIPT_V1");

    uint256 public constant ROLLING_WINDOW_HOURS = 24;
    uint256 public constant HOUR_SECONDS = 3600;
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // -------------------------------------------------------------------------
    // Deterministic Policy Reason Codes (shared with SDK & Web Console)
    // -------------------------------------------------------------------------

    uint16 public constant REASON_OK = 0;
    uint16 public constant REASON_VAULT_PAUSED = 100;
    uint16 public constant REASON_POLICY_INACTIVE = 101;
    uint16 public constant REASON_POLICY_EXPIRED = 102;
    uint16 public constant REASON_ZERO_AMOUNT = 103;
    uint16 public constant REASON_ZERO_MERCHANT = 104;
    uint16 public constant REASON_NONCE_REPLAYED = 105;
    uint16 public constant REASON_AUTH_NOT_YET_VALID = 106;
    uint16 public constant REASON_AUTH_EXPIRED = 107;
    uint16 public constant REASON_PER_TX_CAP_EXCEEDED = 108;
    uint16 public constant REASON_MERCHANT_NOT_ALLOWLISTED = 109;
    uint16 public constant REASON_SUBNET_NOT_ALLOWLISTED = 110;
    uint16 public constant REASON_ROLLING_24H_CAP_EXCEEDED = 111;
    uint16 public constant REASON_INSUFFICIENT_VAULT_BALANCE = 112;

    // -------------------------------------------------------------------------
    // Data Structures
    // -------------------------------------------------------------------------

    struct AgentPolicy {
        bool active;
        uint256 perTxCap;
        uint256 rolling24hCap;
        uint64 expiresAt; // 0 = no expiry; otherwise block.timestamp must be <= expiresAt
        bool enforceMerchantAllowlist;
        bool enforceSubnetAllowlist;
    }

    struct X402Authorization {
        address agent;
        address merchant;
        uint256 amount;
        uint256 validAfter;
        uint256 validBefore;
        bytes32 nonce;
        bytes32 resourceHash; // keccak256(HTTP method + URI + request hash)
        bytes32 targetSubnetId; // Avalanche C-Chain or L1 BlockchainID for Warp/ICM receipts
    }

    struct HourlySpendBucket {
        uint64 hourIndex; // block.timestamp / 3600 + 1 (0 means unused)
        uint192 spent;
    }

    // -------------------------------------------------------------------------
    // State Variables
    // -------------------------------------------------------------------------

    IUSDC3009 public immutable usdc;
    address public owner;
    address public pendingOwner;
    address public guardian;
    bool public paused;

    uint256 private _reentrancyLock = 1;

    mapping(address => AgentPolicy) public agentPolicies;
    mapping(address => mapping(address => bool)) public merchantAllowlist;
    mapping(address => mapping(bytes32 => bool)) public chainSubnetAllowlist;
    mapping(address => mapping(bytes32 => bool)) public usedNonces;
    mapping(bytes32 => bool) public warpReceipts;
    mapping(address => HourlySpendBucket[24]) private _hourlyBuckets;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event OwnershipTransferStarted(address indexed currentOwner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event GuardianUpdated(address indexed previousGuardian, address indexed newGuardian);
    event VaultPaused(address indexed triggeredBy, string reason, uint256 timestamp);
    event VaultUnpaused(address indexed owner, uint256 timestamp);
    event VaultFunded(address indexed from, uint256 amount, bool viaEIP3009);
    event ColdEvacuationExecuted(address indexed owner, address indexed coldWallet, uint256 amount);
    event AgentPolicyConfigured(
        address indexed agent,
        bool active,
        uint256 perTxCap,
        uint256 rolling24hCap,
        uint64 expiresAt,
        bool enforceMerchantAllowlist,
        bool enforceSubnetAllowlist
    );
    event MerchantAllowlistUpdated(address indexed agent, address indexed merchant, bool allowed);
    event ChainSubnetAllowlistUpdated(address indexed agent, bytes32 indexed subnetId, bool allowed);
    event X402SettlementExecuted(
        address indexed agent,
        address indexed merchant,
        uint256 amount,
        bytes32 indexed nonce,
        bytes32 resourceHash,
        bytes32 targetSubnetId,
        bytes32 warpReceiptHash,
        uint256 remaining24h
    );

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error UnauthorizedOwner();
    error UnauthorizedGuardianOrOwner();
    error UnauthorizedPendingOwner();
    error ZeroAddress();
    error ReentrancyBlocked();
    error InvalidPolicyCaps();
    error PolicyViolation(uint16 reasonCode);
    error InvalidSignature();
    error TransferFailed();
    error AlreadyPaused();
    error NotPaused();
    error AmountMismatch();

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyOwner() {
        if (msg.sender != owner) revert UnauthorizedOwner();
        _;
    }

    modifier onlyGuardianOrOwner() {
        if (msg.sender != guardian && msg.sender != owner) revert UnauthorizedGuardianOrOwner();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(address _usdc, address _owner, address _guardian) {
        if (_usdc == address(0) || _owner == address(0) || _guardian == address(0)) {
            revert ZeroAddress();
        }
        usdc = IUSDC3009(_usdc);
        owner = _owner;
        guardian = _guardian;
    }

    // -------------------------------------------------------------------------
    // EIP-712 Domain & Digest Helpers
    // -------------------------------------------------------------------------

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(DOMAIN_NAME)),
                keccak256(bytes(DOMAIN_VERSION)),
                block.chainid,
                address(this)
            )
        );
    }

    function hashX402Authorization(X402Authorization calldata auth) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                X402_AUTHORIZATION_TYPEHASH,
                auth.agent,
                auth.merchant,
                auth.amount,
                auth.validAfter,
                auth.validBefore,
                auth.nonce,
                auth.resourceHash,
                auth.targetSubnetId
            )
        );
    }

    function computeX402Digest(X402Authorization calldata auth) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), hashX402Authorization(auth)));
    }

    // -------------------------------------------------------------------------
    // Ownership & Guardian Controls
    // -------------------------------------------------------------------------

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert UnauthorizedPendingOwner();
        address prev = owner;
        owner = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferred(prev, owner);
    }

    function setGuardian(address newGuardian) external onlyOwner {
        if (newGuardian == address(0)) revert ZeroAddress();
        address prev = guardian;
        guardian = newGuardian;
        emit GuardianUpdated(prev, newGuardian);
    }

    /// @notice 1-tx emergency freeze callable by Guardian or Owner.
    function emergencyPause(string calldata reason) external onlyGuardianOrOwner {
        if (paused) revert AlreadyPaused();
        paused = true;
        emit VaultPaused(msg.sender, reason, block.timestamp);
    }

    /// @notice Only Owner can unpause after verifying incident containment.
    function unpause() external onlyOwner {
        if (!paused) revert NotPaused();
        paused = false;
        emit VaultUnpaused(msg.sender, block.timestamp);
    }

    // -------------------------------------------------------------------------
    // Vault Funding & Owner Cold Evacuation
    // -------------------------------------------------------------------------

    /// @notice Standard ERC-20 deposit (requires prior USDC approval).
    function deposit(uint256 amount) external nonReentrant {
        if (amount == 0) revert PolicyViolation(REASON_ZERO_AMOUNT);
        if (!usdc.transferFrom(msg.sender, address(this), amount)) revert TransferFailed();
        emit VaultFunded(msg.sender, amount, false);
    }

    /// @notice Gasless vault top-up using native Circle USDC EIP-3009 `receiveWithAuthorization`.
    function depositWithAuthorization(
        address from,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (value == 0) revert PolicyViolation(REASON_ZERO_AMOUNT);
        usdc.receiveWithAuthorization(from, address(this), value, validAfter, validBefore, nonce, v, r, s);
        emit VaultFunded(from, value, true);
    }

    /// @notice Owner-only emergency sweep to a cold wallet (executable even while paused).
    function coldEvacuate(address coldWallet) external onlyOwner nonReentrant returns (uint256 swept) {
        if (coldWallet == address(0)) revert ZeroAddress();
        swept = usdc.balanceOf(address(this));
        if (swept > 0) {
            if (!usdc.transfer(coldWallet, swept)) revert TransferFailed();
        }
        emit ColdEvacuationExecuted(msg.sender, coldWallet, swept);
    }

    // -------------------------------------------------------------------------
    // Policy & Allowlist Management (Owner Only)
    // -------------------------------------------------------------------------

    function setAgentPolicy(
        address agent,
        bool active,
        uint256 perTxCap,
        uint256 rolling24hCap,
        uint64 expiresAt,
        bool enforceMerchantAllowlist,
        bool enforceSubnetAllowlist
    ) external onlyOwner {
        if (agent == address(0)) revert ZeroAddress();
        if (perTxCap == 0 || rolling24hCap == 0 || perTxCap > rolling24hCap || rolling24hCap > type(uint192).max) {
            revert InvalidPolicyCaps();
        }
        agentPolicies[agent] = AgentPolicy({
            active: active,
            perTxCap: perTxCap,
            rolling24hCap: rolling24hCap,
            expiresAt: expiresAt,
            enforceMerchantAllowlist: enforceMerchantAllowlist,
            enforceSubnetAllowlist: enforceSubnetAllowlist
        });
        emit AgentPolicyConfigured(
            agent, active, perTxCap, rolling24hCap, expiresAt, enforceMerchantAllowlist, enforceSubnetAllowlist
        );
    }

    function setMerchantAllowlist(address agent, address merchant, bool allowed) external onlyOwner {
        if (agent == address(0) || merchant == address(0)) revert ZeroAddress();
        merchantAllowlist[agent][merchant] = allowed;
        emit MerchantAllowlistUpdated(agent, merchant, allowed);
    }

    function setChainSubnetAllowlist(address agent, bytes32 subnetId, bool allowed) external onlyOwner {
        if (agent == address(0)) revert ZeroAddress();
        chainSubnetAllowlist[agent][subnetId] = allowed;
        emit ChainSubnetAllowlistUpdated(agent, subnetId, allowed);
    }

    // -------------------------------------------------------------------------
    // Zero-Gas Pre-Flight Policy Simulation (Non-Reverting)
    // -------------------------------------------------------------------------

    /// @notice Computes the agent's cumulative spend across the active sliding 24-hour window.
    function getRolling24hSpent(address agent) public view returns (uint256 totalSpent) {
        uint64 currentHour = uint64(block.timestamp / HOUR_SECONDS) + 1;
        HourlySpendBucket[24] storage buckets = _hourlyBuckets[agent];
        for (uint256 i = 0; i < ROLLING_WINDOW_HOURS; ++i) {
            HourlySpendBucket memory b = buckets[i];
            if (b.hourIndex != 0 && b.hourIndex + ROLLING_WINDOW_HOURS > currentHour && b.hourIndex <= currentHour) {
                totalSpent += uint256(b.spent);
            }
        }
    }

    /// @notice Non-reverting pre-flight policy evaluator for AI agent SDKs & x402 facilitators.
    /// @return allowed True iff settlement will pass every policy and balance invariant.
    /// @return reasonCode 0 on success; deterministic 100-112 reason code on rejection.
    /// @return remaining24h Remaining rolling 24h USDC budget before this transaction.
    function simulatePolicyCheck(
        address agent,
        address merchant,
        uint256 amount,
        bytes32 nonce,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 targetSubnetId
    ) public view returns (bool allowed, uint16 reasonCode, uint256 remaining24h) {
        return _evaluatePolicy(
            agent, merchant, amount, nonce, validAfter, validBefore, targetSubnetId, usdc.balanceOf(address(this))
        );
    }

    // -------------------------------------------------------------------------
    // Replay-Protected Gasless x402 Settlement
    // -------------------------------------------------------------------------

    /// @notice Settles an HTTP 402 x402 payment from vault USDC using the agent's EIP-712 signature.
    ///         Anyone (merchant or x402 facilitator) may relay this tx so the agent pays 0 AVAX gas.
    function settleX402Authorization(X402Authorization calldata auth, uint8 v, bytes32 r, bytes32 s)
        external
        nonReentrant
        returns (bytes32 warpReceiptHash)
    {
        (bool allowed, uint16 reasonCode,) = _evaluatePolicy(
            auth.agent,
            auth.merchant,
            auth.amount,
            auth.nonce,
            auth.validAfter,
            auth.validBefore,
            auth.targetSubnetId,
            usdc.balanceOf(address(this))
        );
        if (!allowed) revert PolicyViolation(reasonCode);

        _verifyAgentSignature(auth, v, r, s);
        warpReceiptHash = _recordAndTransfer(auth);
    }

    /// @notice End-to-end atomic EIP-3009 USDC + x402 Policy Settlement:
    ///         Pulls exact USDC from `treasuryPayer` via Circle EIP-3009 `receiveWithAuthorization`
    ///         and atomically settles to `auth.merchant` ONLY IF every AvaxGuard agent policy passes.
    function settleWithUSDC3009(
        X402Authorization calldata auth,
        uint8 agentV,
        bytes32 agentR,
        bytes32 agentS,
        address treasuryPayer,
        uint256 usdcValidAfter,
        uint256 usdcValidBefore,
        bytes32 usdcNonce,
        uint8 usdcV,
        bytes32 usdcR,
        bytes32 usdcS
    ) external nonReentrant returns (bytes32 warpReceiptHash) {
        // Pre-check policy assuming the atomic EIP-3009 inflow will cover auth.amount.
        (bool allowed, uint16 reasonCode,) = _evaluatePolicy(
            auth.agent,
            auth.merchant,
            auth.amount,
            auth.nonce,
            auth.validAfter,
            auth.validBefore,
            auth.targetSubnetId,
            usdc.balanceOf(address(this)) + auth.amount
        );
        if (!allowed) revert PolicyViolation(reasonCode);

        _verifyAgentSignature(auth, agentV, agentR, agentS);

        // Pull USDC into vault via native Circle EIP-3009 receiveWithAuthorization (zero ERC-20 approve).
        uint256 balBefore = usdc.balanceOf(address(this));
        usdc.receiveWithAuthorization(
            treasuryPayer,
            address(this),
            auth.amount,
            usdcValidAfter,
            usdcValidBefore,
            usdcNonce,
            usdcV,
            usdcR,
            usdcS
        );
        if (usdc.balanceOf(address(this)) - balBefore < auth.amount) revert AmountMismatch();

        warpReceiptHash = _recordAndTransfer(auth);
    }

    // -------------------------------------------------------------------------
    // Internal Policy & Accounting Logic
    // -------------------------------------------------------------------------

    function _evaluatePolicy(
        address agent,
        address merchant,
        uint256 amount,
        bytes32 nonce,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 targetSubnetId,
        uint256 availableBalance
    ) internal view returns (bool allowed, uint16 reasonCode, uint256 remaining24h) {
        AgentPolicy memory policy = agentPolicies[agent];
        uint256 spent24h = getRolling24hSpent(agent);
        remaining24h = policy.rolling24hCap > spent24h ? policy.rolling24hCap - spent24h : 0;

        if (paused) return (false, REASON_VAULT_PAUSED, remaining24h);
        if (!policy.active) return (false, REASON_POLICY_INACTIVE, remaining24h);
        if (policy.expiresAt != 0 && block.timestamp > policy.expiresAt) {
            return (false, REASON_POLICY_EXPIRED, remaining24h);
        }
        if (amount == 0) return (false, REASON_ZERO_AMOUNT, remaining24h);
        if (merchant == address(0)) return (false, REASON_ZERO_MERCHANT, remaining24h);
        if (usedNonces[agent][nonce]) return (false, REASON_NONCE_REPLAYED, remaining24h);
        if (block.timestamp < validAfter) return (false, REASON_AUTH_NOT_YET_VALID, remaining24h);
        if (block.timestamp > validBefore) return (false, REASON_AUTH_EXPIRED, remaining24h);
        if (amount > policy.perTxCap) return (false, REASON_PER_TX_CAP_EXCEEDED, remaining24h);
        if (policy.enforceMerchantAllowlist && !merchantAllowlist[agent][merchant]) {
            return (false, REASON_MERCHANT_NOT_ALLOWLISTED, remaining24h);
        }
        if (policy.enforceSubnetAllowlist && !chainSubnetAllowlist[agent][targetSubnetId]) {
            return (false, REASON_SUBNET_NOT_ALLOWLISTED, remaining24h);
        }
        if (amount > remaining24h) return (false, REASON_ROLLING_24H_CAP_EXCEEDED, remaining24h);
        if (amount > availableBalance) return (false, REASON_INSUFFICIENT_VAULT_BALANCE, remaining24h);

        return (true, REASON_OK, remaining24h);
    }

    function _verifyAgentSignature(X402Authorization calldata auth, uint8 v, bytes32 r, bytes32 s) internal view {
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N) {
            revert InvalidSignature();
        }
        bytes32 digest = computeX402Digest(auth);
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != auth.agent) {
            revert InvalidSignature();
        }
    }

    function _recordAndTransfer(X402Authorization calldata auth) internal returns (bytes32 warpReceiptHash) {
        usedNonces[auth.agent][auth.nonce] = true;

        uint64 currentHour = uint64(block.timestamp / HOUR_SECONDS) + 1;
        uint256 slot = uint256(currentHour) % ROLLING_WINDOW_HOURS;
        HourlySpendBucket storage bucket = _hourlyBuckets[auth.agent][slot];
        if (bucket.hourIndex == currentHour) {
            bucket.spent += uint192(auth.amount);
        } else {
            bucket.hourIndex = currentHour;
            bucket.spent = uint192(auth.amount);
        }

        uint256 spentAfter = getRolling24hSpent(auth.agent);
        uint256 cap = agentPolicies[auth.agent].rolling24hCap;
        uint256 remainingAfter = cap > spentAfter ? cap - spentAfter : 0;

        warpReceiptHash = keccak256(
            abi.encode(
                WARP_RECEIPT_TAG,
                block.chainid,
                address(this),
                auth.agent,
                auth.merchant,
                auth.amount,
                auth.nonce,
                auth.resourceHash,
                auth.targetSubnetId,
                block.timestamp
            )
        );
        warpReceipts[warpReceiptHash] = true;

        if (!usdc.transfer(auth.merchant, auth.amount)) revert TransferFailed();

        emit X402SettlementExecuted(
            auth.agent,
            auth.merchant,
            auth.amount,
            auth.nonce,
            auth.resourceHash,
            auth.targetSubnetId,
            warpReceiptHash,
            remainingAfter
        );
    }
}
