# AvaxGuard-402

**Non-Custodial EIP-3009 + HTTP `402` (`x402`) AI Agent Spend Policy Firewall for Avalanche C-Chain (`43114`), Fuji (`43113`), and Warp/ICM Cross-L1 Receipts**

[![License: MIT](https://img.shields.io/badge/License-MIT-E84142.svg)](./LICENSE)
[![Solidity 0.8.24](https://img.shields.io/badge/Solidity-0.8.24-10B981.svg)](./contracts/src/AvaxGuardPolicyVault.sol)
[![Foundry Tests](https://img.shields.io/badge/Forge_Tests-24%2F24_Pass_(768_Fuzz)-10B981.svg)](./contracts/test/AvaxGuard402.t.sol)
[![Node 22 SDK](https://img.shields.io/badge/Node_22_SDK-10%2F10_Pass_(Zero_Deps)-10B981.svg)](./sdk/avaxguard.mjs)

- **Live Interactive Studio**: https://shah-limon.github.io/devcrypto-hub/avaxguard/
- **Public GitHub Repository**: https://github.com/Shah-Limon/avalanche-avaxguard-402
- **Team1 Mini Grant Proposal**: [AVAX_TEAM1_MINI_GRANT_PROPOSAL.md](./AVAX_TEAM1_MINI_GRANT_PROPOSAL.md)

---

## Why AvaxGuard-402 on Avalanche?

Autonomous AI agents calling paid inference APIs, market data feeds, and compute tools via **HTTP `402 Payment Required` (`x402`)** require sub-second finality and sub-cent settlement fees — making **Avalanche C-Chain (`43114`)** and **Avalanche L1s** the ideal settlement substrate.

However, giving an autonomous agent a funded EOA private key introduces catastrophic risk: a single **prompt injection**, **infinite retry loop**, **rogue API redirect**, or **signature replay** can drain an entire USDC treasury in seconds.

**AvaxGuard-402** solves this natively on Avalanche without custodial intermediaries:

1. **Deterministic On-Chain Policy Firewall (`AvaxGuardPolicyVault.sol`)**
   - Enforces per-agent **`perTxCap`**, **`rolling24hCap`** (using an **O(24) constant-gas 24-bucket hourly sliding window** immune to midnight boundary-burst exploits), **`expiresAt`**, **`merchantAllowlist`**, and **`chainSubnetAllowlist`** (Avalanche C-Chain & Warp/ICM L1 blockchain IDs).
   - **Gasless Agent Settlement (`settleX402Authorization`)**: The AI agent only signs an EIP-712 `X402Authorization` with a unique `bytes32 nonce`; any x402 facilitator or merchant relays the transaction so the agent holds **0 AVAX** and cannot burn gas.
   - **Native Circle USDC EIP-3009 Integration (`depositWithAuthorization` & `settleWithUSDC3009`)**: Integrates directly with Avalanche C-Chain native USDC (`0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E`) via `receiveWithAuthorization` — zero ERC-20 `approve()` transactions required.
   - **Strict Role Separation (`owner` vs `guardian`)**: A monitoring `guardian` can execute a **1-transaction `emergencyPause()`** on anomaly detection, while **ONLY `owner`** can unpause, modify policies, or execute `coldEvacuate(coldWallet)` (even while paused).
   - **Zero-Gas Pre-Flight Verification (`simulatePolicyCheck`)**: Non-reverting `view` function returning `(bool allowed, uint16 reasonCode, uint256 remaining24h)` so agent SDKs validate payments before signing or relaying.
   - **Verifiable Warp / ICM Cross-L1 Policy Receipts**: Every settlement stores and emits a deterministic `warpReceiptHash` binding `(chainId, vault, agent, merchant, amount, nonce, resourceHash, targetSubnetId, timestamp)` for cross-L1 attestation.

2. **Zero-Dependency Node 22 ESM SDK (`sdk/avaxguard.mjs` + `sdk/avaxguard.d.ts`)**
   - Pure-JS Ethereum Keccak-256 (verified bit-exact against live Avalanche C-Chain & Fuji native USDC `DOMAIN_SEPARATOR()`).
   - EIP-712 typed-data builders for both `AvaxGuardPolicyVault` (`X402Authorization`) and Circle native USDC (`TransferWithAuthorization` / `ReceiveWithAuthorization`).
   - HTTP `402` challenge header parser & verifier supporting both `WWW-Authenticate: x402 ...` and Base64-JSON `PAYMENT-REQUIRED` headers.
   - Deterministic `AvaxGuardPolicySimulator` mirroring Solidity reason codes `0` and `100–112`.

3. **Zero-CDN Interactive Avalanche Studio (`web/index.html`)**
   - Self-contained single-file Avalanche Crimson dark UI (`#E84142` / `#0D0F14` / `#10B981`) with 4 one-click live scenarios, interactive EIP-712/EIP-3009 cryptographic inspector, 24-bucket sliding-window visualizer, audit ledger, and Solidity/SDK reference tabs.

---

## Live Avalanche RPC Verification

Run `node scripts/probe-avax-rpc.mjs` to perform a read-only live RPC probe against public Avalanche C-Chain and Fuji endpoints:

| Network | Chain ID | Verified Block | Native USDC Contract | Bytecode | Metadata | On-Chain `DOMAIN_SEPARATOR()` | SDK Match |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :---: |
| **Avalanche C-Chain** | `43114` | `103,940,392` | `0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E` | `1,852 B` | `"USD Coin"` (`USDC`), 6 dec, v`2` | `0xbbea200329a938bc3438984a49cb0732e66d66d7bd59c127abacc1710e77f7b3` | **Exact Match** |
| **Avalanche Fuji** | `43113` | `63,171,099` | `0x5425890298aed601595a70AB815c96711a31Bc65` | `1,852 B` | `"USD Coin"` (`USDC`), 6 dec, v`2` | `0xfe9fa105a0e9629446730e544caa6b8d05d8d4fc93451750dc50e2ddd6d374b3` | **Exact Match** |

---

## Repository Structure

```text
avalanche-avaxguard-402/
├── contracts/
│   ├── foundry.toml
│   ├── src/
│   │   ├── interfaces/IUSDC3009.sol      # Authentic Circle FiatTokenV2_2 / EIP-3009 interface
│   │   ├── MockUSDC3009.sol              # Local EIP-3009 USDC replica matching C-Chain DOMAIN_SEPARATOR
│   │   └── AvaxGuardPolicyVault.sol      # Non-custodial x402 + EIP-3009 agent firewall & Warp receipts
│   ├── test/AvaxGuard402.t.sol           # 24 Foundry tests (21 unit + 3 fuzz suites x 256 runs)
│   └── script/DeployAvaxGuard402.s.sol   # Deterministic C-Chain & Fuji deployment script
├── sdk/
│   ├── avaxguard.mjs                     # Zero-dependency Node 22 ESM SDK
│   └── avaxguard.d.ts                    # Complete TypeScript definitions
├── test/sdk.test.mjs                     # 10 Node built-in test runner checks
├── scripts/
│   ├── probe-avax-rpc.mjs                # Live Avalanche C-Chain & Fuji native USDC RPC probe
│   └── audit-web.mjs                     # Headless Playwright QA (1440x900 & 390x844)
├── web/index.html                        # Zero-CDN interactive firewall studio
├── AVAX_TEAM1_MINI_GRANT_PROPOSAL.md     # $10,000 Avalanche Team1 Builder Mini Grant proposal
└── LICENSE                               # MIT License
```

---

## Quick Start

### 1. Run Foundry Smart Contract Tests (`24/24` Pass, `768` Fuzz Runs)
```bash
cd contracts
forge test -vv
```

### 2. Run Zero-Dependency Node 22 SDK Tests (`10/10` Pass)
```bash
node --test test/sdk.test.mjs
```

### 3. Probe Live Avalanche C-Chain & Fuji RPC + Native USDC Bytecode
```bash
node scripts/probe-avax-rpc.mjs
```

### 4. Deploy to Avalanche Fuji (`43113`) or C-Chain (`43114`)
```bash
cd contracts
export AVAXGUARD_OWNER=0xYourOwnerAddress
export AVAXGUARD_GUARDIAN=0xYourGuardianAddress
forge script script/DeployAvaxGuard402.s.sol \
  --rpc-url avalanche_fuji \
  --broadcast --verify
```

---

## Deterministic Policy Reason Codes

| Code | Constant | Trigger Condition |
| :-: | :--- | :--- |
| `0` | `REASON_OK` | Settlement approved; Warp/ICM receipt emitted |
| `100` | `REASON_VAULT_PAUSED` | Guardian or Owner 1-tx emergency freeze active |
| `101` | `REASON_POLICY_INACTIVE` | Agent has no active policy configured |
| `102` | `REASON_POLICY_EXPIRED` | `block.timestamp > policy.expiresAt` |
| `103` | `REASON_ZERO_AMOUNT` | Requested x402 amount is `0` |
| `104` | `REASON_ZERO_MERCHANT` | Merchant address is `address(0)` |
| `105` | `REASON_NONCE_REPLAYED` | `bytes32 nonce` already consumed for this agent |
| `106` | `REASON_AUTH_NOT_YET_VALID` | `block.timestamp < validAfter` |
| `107` | `REASON_AUTH_EXPIRED` | `block.timestamp > validBefore` |
| `108` | `REASON_PER_TX_CAP_EXCEEDED` | Amount exceeds agent's `perTxCap` |
| `109` | `REASON_MERCHANT_NOT_ALLOWLISTED` | Merchant missing from agent's `merchantAllowlist` |
| `110` | `REASON_SUBNET_NOT_ALLOWLISTED` | `targetSubnetId` missing from `chainSubnetAllowlist` |
| `111` | `REASON_ROLLING_24H_CAP_EXCEEDED` | Sliding 24h window budget exhausted |
| `112` | `REASON_INSUFFICIENT_VAULT_BALANCE` | Vault USDC liquidity below requested amount |

---

## License

Released under the [MIT License](./LICENSE).
