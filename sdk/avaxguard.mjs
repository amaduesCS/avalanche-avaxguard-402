/**
 * AvaxGuard-402 Zero-Dependency Node 22 ESM SDK
 * Non-custodial EIP-3009 + HTTP 402 (x402) AI Agent Spend Policy Firewall
 * for Avalanche C-Chain (43114), Fuji Testnet (43113), and Warp/ICM L1 Receipts.
 */

import { randomBytes } from "node:crypto";

// -----------------------------------------------------------------------------
// Avalanche Network & Native Circle USDC Constants (Live-Verified)
// -----------------------------------------------------------------------------

export const AVAX_NETWORKS = Object.freeze({
  cchain: Object.freeze({
    key: "cchain",
    name: "Avalanche C-Chain",
    caip2: "eip155:43114",
    chainId: 43114,
    rpcUrl: "https://api.avax.network/ext/bc/C/rpc",
    explorerUrl: "https://snowtrace.io",
    usdcAddress: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    usdcName: "USD Coin",
    usdcVersion: "2",
    usdcDecimals: 6,
    usdcDomainSeparator:
      "0xbbea200329a938bc3438984a49cb0732e66d66d7bd59c127abacc1710e77f7b3",
    subnetLabel: "AVALANCHE_C_CHAIN_43114",
  }),
  fuji: Object.freeze({
    key: "fuji",
    name: "Avalanche Fuji Testnet",
    caip2: "eip155:43113",
    chainId: 43113,
    rpcUrl: "https://api.avax-test.network/ext/bc/C/rpc",
    explorerUrl: "https://testnet.snowtrace.io",
    usdcAddress: "0x5425890298aed601595a70AB815c96711a31Bc65",
    usdcName: "USD Coin",
    usdcVersion: "2",
    usdcDecimals: 6,
    usdcDomainSeparator:
      "0xfe9fa105a0e9629446730e544caa6b8d05d8d4fc93451750dc50e2ddd6d374b3",
    subnetLabel: "AVALANCHE_FUJI_43113",
  }),
});

export const REASON_CODES = Object.freeze({
  OK: 0,
  VAULT_PAUSED: 100,
  POLICY_INACTIVE: 101,
  POLICY_EXPIRED: 102,
  ZERO_AMOUNT: 103,
  ZERO_MERCHANT: 104,
  NONCE_REPLAYED: 105,
  AUTH_NOT_YET_VALID: 106,
  AUTH_EXPIRED: 107,
  PER_TX_CAP_EXCEEDED: 108,
  MERCHANT_NOT_ALLOWLISTED: 109,
  SUBNET_NOT_ALLOWLISTED: 110,
  ROLLING_24H_CAP_EXCEEDED: 111,
  INSUFFICIENT_VAULT_BALANCE: 112,
});

export const REASON_LABELS = Object.freeze({
  0: "APPROVED",
  100: "VAULT_PAUSED",
  101: "POLICY_INACTIVE",
  102: "POLICY_EXPIRED",
  103: "ZERO_AMOUNT",
  104: "ZERO_MERCHANT",
  105: "NONCE_REPLAYED",
  106: "AUTH_NOT_YET_VALID",
  107: "AUTH_EXPIRED",
  108: "PER_TX_CAP_EXCEEDED",
  109: "MERCHANT_NOT_ALLOWLISTED",
  110: "SUBNET_NOT_ALLOWLISTED",
  111: "ROLLING_24H_CAP_EXCEEDED",
  112: "INSUFFICIENT_VAULT_BALANCE",
});

// -----------------------------------------------------------------------------
// Pure-JS Ethereum Keccak-256 (0x01 padding, matches Solidity keccak256 exactly)
// -----------------------------------------------------------------------------

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        st[j + i] ^= t;
      }
    }
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    st[0] ^= KECCAK_RC[round];
  }
}

/**
 * Computes Ethereum Keccak-256 over a Uint8Array, UTF-8 string, or 0x-prefixed hex bytes.
 * @param {Uint8Array | string} input
 * @param {{ hexInput?: boolean }} [opts]
 * @returns {string} 0x-prefixed 64-char hex digest
 */
export function keccak256Hex(input, opts = {}) {
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (typeof input === "string") {
    if (opts.hexInput) {
      bytes = hexToBytes(input);
    } else {
      bytes = new TextEncoder().encode(input);
    }
  } else {
    throw new TypeError("keccak256Hex expects Uint8Array or string");
  }

  const rate = 136; // 1088 bits for Keccak-256
  const st = new Array(25).fill(0n);

  let offset = 0;
  while (offset + rate <= bytes.length) {
    for (let i = 0; i < rate / 8; i++) {
      st[i] ^= readLe64(bytes, offset + i * 8);
    }
    keccakF1600(st);
    offset += rate;
  }

  const block = new Uint8Array(rate);
  const rem = bytes.length - offset;
  if (rem > 0) block.set(bytes.subarray(offset), 0);
  block[rem] ^= 0x01; // Original Keccak padding (NOT SHA3 0x06)
  block[rate - 1] ^= 0x80;

  for (let i = 0; i < rate / 8; i++) {
    st[i] ^= readLe64(block, i * 8);
  }
  keccakF1600(st);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    writeLe64(out, i * 8, st[i]);
  }
  return "0x" + bytesToHex(out);
}

function readLe64(buf, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[off + i]);
  }
  return v;
}

function writeLe64(buf, off, val) {
  let v = val;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function hexToBytes(hex) {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid hex string: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

function pad32Hex(hexNoPrefix) {
  if (hexNoPrefix.length > 64) throw new Error("Value exceeds 32 bytes");
  return hexNoPrefix.padStart(64, "0");
}

function encodeAddressWord(addr) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) throw new Error(`Invalid EVM address: ${addr}`);
  return pad32Hex(addr.slice(2).toLowerCase());
}

function encodeUint256Word(val) {
  const n = BigInt(val);
  if (n < 0n) throw new Error("uint256 cannot be negative");
  return pad32Hex(n.toString(16));
}

function encodeBytes32Word(b32) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(b32)) throw new Error(`Invalid bytes32: ${b32}`);
  return b32.slice(2).toLowerCase();
}

export function normalizeAddress(addr) {
  if (typeof addr !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    throw new Error(`Invalid address: ${addr}`);
  }
  return addr.toLowerCase();
}

export function randomNonce32() {
  return "0x" + randomBytes(32).toString("hex");
}

export function parseUSDC(humanAmount) {
  const s = String(humanAmount).trim().replace(/^\$/, "");
  if (!/^\d+(\.\d{1,6})?$/.test(s)) {
    throw new Error(`Invalid USDC decimal amount: ${humanAmount}`);
  }
  const [whole, frac = ""] = s.split(".");
  return BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, "0"));
}

export function formatUSDC(microUnits) {
  const n = BigInt(microUnits);
  const sign = n < 0n ? "-" : "";
  const abs = n < 0n ? -n : n;
  const whole = abs / 1_000_000n;
  const frac = (abs % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  return frac ? `${sign}$${whole}.${frac}` : `${sign}$${whole}.00`;
}

// -----------------------------------------------------------------------------
// EIP-712 Type Hashes & Typed-Data Builders (AvaxGuard402 + Native USDC EIP-3009)
// -----------------------------------------------------------------------------

export const EIP712_DOMAIN_TYPEHASH = keccak256Hex(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
);

export const X402_AUTHORIZATION_TYPEHASH = keccak256Hex(
  "X402Authorization(address agent,address merchant,uint256 amount,uint256 validAfter,uint256 validBefore,bytes32 nonce,bytes32 resourceHash,bytes32 targetSubnetId)"
);

export const TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256Hex(
  "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
);

export const RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256Hex(
  "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
);

export const WARP_RECEIPT_TAG = keccak256Hex("AVAXGUARD_402_WARP_ICM_RECEIPT_V1");

export function computeEip712DomainSeparator({ name, version, chainId, verifyingContract }) {
  const encoded =
    "0x" +
    encodeBytes32Word(EIP712_DOMAIN_TYPEHASH) +
    encodeBytes32Word(keccak256Hex(name)) +
    encodeBytes32Word(keccak256Hex(version)) +
    encodeUint256Word(chainId) +
    encodeAddressWord(verifyingContract);
  return keccak256Hex(encoded, { hexInput: true });
}

export function computeEip712Digest(domainSeparator, structHash) {
  const packed = "0x1901" + encodeBytes32Word(domainSeparator) + encodeBytes32Word(structHash);
  return keccak256Hex(packed, { hexInput: true });
}

/**
 * Builds EIP-712 typed-data payload + exact Solidity-compatible digest for AvaxGuardPolicyVault.
 */
export function buildX402TypedData({
  chainId = AVAX_NETWORKS.cchain.chainId,
  vaultAddress,
  authorization,
}) {
  const domain = {
    name: "AvaxGuard402",
    version: "1",
    chainId: Number(chainId),
    verifyingContract: vaultAddress,
  };

  const resourceHash = /^0x[0-9a-fA-F]{64}$/.test(authorization.resourceHash)
    ? authorization.resourceHash.toLowerCase()
    : keccak256Hex(String(authorization.resourceHash));

  const targetSubnetId = /^0x[0-9a-fA-F]{64}$/.test(authorization.targetSubnetId)
    ? authorization.targetSubnetId.toLowerCase()
    : keccak256Hex(String(authorization.targetSubnetId));

  const nonce = authorization.nonce || randomNonce32();
  const message = {
    agent: authorization.agent,
    merchant: authorization.merchant,
    amount: BigInt(authorization.amount).toString(),
    validAfter: BigInt(authorization.validAfter).toString(),
    validBefore: BigInt(authorization.validBefore).toString(),
    nonce,
    resourceHash,
    targetSubnetId,
  };

  const domainSeparator = computeEip712DomainSeparator(domain);
  const structEncoded =
    "0x" +
    encodeBytes32Word(X402_AUTHORIZATION_TYPEHASH) +
    encodeAddressWord(message.agent) +
    encodeAddressWord(message.merchant) +
    encodeUint256Word(message.amount) +
    encodeUint256Word(message.validAfter) +
    encodeUint256Word(message.validBefore) +
    encodeBytes32Word(message.nonce) +
    encodeBytes32Word(message.resourceHash) +
    encodeBytes32Word(message.targetSubnetId);

  const structHash = keccak256Hex(structEncoded, { hexInput: true });
  const digest = computeEip712Digest(domainSeparator, structHash);

  return {
    domain,
    primaryType: "X402Authorization",
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      X402Authorization: [
        { name: "agent", type: "address" },
        { name: "merchant", type: "address" },
        { name: "amount", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
        { name: "resourceHash", type: "bytes32" },
        { name: "targetSubnetId", type: "bytes32" },
      ],
    },
    message,
    domainSeparator,
    structHash,
    digest,
  };
}

/**
 * Builds authentic Circle USDC EIP-3009 typed-data for Avalanche C-Chain (43114) or Fuji (43113).
 */
export function buildUSDC3009TypedData({
  chainId = AVAX_NETWORKS.cchain.chainId,
  usdcAddress = chainId === 43113
    ? AVAX_NETWORKS.fuji.usdcAddress
    : AVAX_NETWORKS.cchain.usdcAddress,
  method = "TransferWithAuthorization",
  from,
  to,
  value,
  validAfter,
  validBefore,
  nonce = randomNonce32(),
}) {
  if (method !== "TransferWithAuthorization" && method !== "ReceiveWithAuthorization") {
    throw new Error(`Unsupported EIP-3009 method: ${method}`);
  }

  const domain = {
    name: "USD Coin",
    version: "2",
    chainId: Number(chainId),
    verifyingContract: usdcAddress,
  };

  const typeHash =
    method === "ReceiveWithAuthorization"
      ? RECEIVE_WITH_AUTHORIZATION_TYPEHASH
      : TRANSFER_WITH_AUTHORIZATION_TYPEHASH;

  const message = {
    from,
    to,
    value: BigInt(value).toString(),
    validAfter: BigInt(validAfter).toString(),
    validBefore: BigInt(validBefore).toString(),
    nonce,
  };

  const domainSeparator = computeEip712DomainSeparator(domain);
  const structEncoded =
    "0x" +
    encodeBytes32Word(typeHash) +
    encodeAddressWord(message.from) +
    encodeAddressWord(message.to) +
    encodeUint256Word(message.value) +
    encodeUint256Word(message.validAfter) +
    encodeUint256Word(message.validBefore) +
    encodeBytes32Word(message.nonce);

  const structHash = keccak256Hex(structEncoded, { hexInput: true });
  const digest = computeEip712Digest(domainSeparator, structHash);

  return {
    domain,
    primaryType: method,
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      [method]: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    message,
    domainSeparator,
    structHash,
    digest,
  };
}

// -----------------------------------------------------------------------------
// HTTP 402 (x402) Header Parser & Verifier
// -----------------------------------------------------------------------------

/**
 * Parses an HTTP 402 payment requirement header.
 * Supports:
 *   1. Key-value `WWW-Authenticate: x402 scheme="exact", network="eip155:43114", ...`
 *   2. Raw JSON or Base64-encoded JSON `PAYMENT-REQUIRED` header
 * @param {string} headerValue
 */
export function parseHttp402Header(headerValue) {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    throw new Error("Empty HTTP 402 payment header");
  }
  const trimmed = headerValue.trim();

  // Case 1: Key-value WWW-Authenticate / X-Payment-402 header
  if (/^x402\s+/i.test(trimmed)) {
    const rest = trimmed.replace(/^x402\s+/i, "");
    const params = {};
    const regex = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))/g;
    let m;
    while ((m = regex.exec(rest)) !== null) {
      params[m[1]] = m[2] !== undefined ? m[2] : m[3];
    }
    return normalizeX402Challenge(params);
  }

  // Case 2: Raw JSON or Base64 JSON
  let jsonStr = trimmed;
  if (!trimmed.startsWith("{")) {
    try {
      jsonStr = Buffer.from(trimmed, "base64").toString("utf8");
    } catch {
      throw new Error("Unable to decode base64 HTTP 402 header");
    }
  }
  const parsed = JSON.parse(jsonStr);
  const candidate = Array.isArray(parsed.accepts) ? parsed.accepts[0] : parsed;
  return normalizeX402Challenge(candidate);
}

function normalizeX402Challenge(raw) {
  const networkStr = String(raw.network || raw.chainId || "eip155:43114");
  const chainMatch = networkStr.match(/(\d+)$/);
  const chainId = chainMatch ? Number(chainMatch[1]) : 43114;

  const merchant = raw.payTo || raw.merchant || raw.recipient;
  if (!merchant || !/^0x[0-9a-fA-F]{40}$/.test(merchant)) {
    throw new Error("HTTP 402 challenge missing valid payTo/merchant address");
  }

  const asset =
    raw.asset ||
    raw.token ||
    (chainId === 43113 ? AVAX_NETWORKS.fuji.usdcAddress : AVAX_NETWORKS.cchain.usdcAddress);

  const amountRaw = raw.maxAmountRequired ?? raw.amount ?? raw.value;
  if (amountRaw === undefined || amountRaw === null) {
    throw new Error("HTTP 402 challenge missing amount");
  }
  const amount = String(amountRaw).includes(".")
    ? parseUSDC(amountRaw)
    : BigInt(amountRaw);

  const resource = String(raw.resource || raw.uri || "POST /x402");
  const resourceHash = raw.resourceHash || keccak256Hex(resource);
  const expiresAt = raw.expiresAt
    ? Number(raw.expiresAt)
    : raw.maxTimeoutSeconds
      ? Math.floor(Date.now() / 1000) + Number(raw.maxTimeoutSeconds)
      : Math.floor(Date.now() / 1000) + 300;

  const subnetId =
    raw.targetSubnetId ||
    keccak256Hex(chainId === 43113 ? AVAX_NETWORKS.fuji.subnetLabel : AVAX_NETWORKS.cchain.subnetLabel);

  return {
    scheme: raw.scheme || "exact",
    network: `eip155:${chainId}`,
    chainId,
    asset,
    merchant,
    amount,
    amountFormatted: formatUSDC(amount),
    resource,
    resourceHash,
    targetSubnetId: subnetId,
    expiresAt,
    nonce: raw.nonce || null,
  };
}

/**
 * Verifies an HTTP 402 challenge against allowed Avalanche networks & native USDC contracts.
 */
export function verifyHttp402Challenge(
  challenge,
  {
    allowedChainIds = [43114, 43113],
    requireNativeUSDC = true,
    nowSeconds = Math.floor(Date.now() / 1000),
  } = {}
) {
  const issues = [];
  if (challenge.scheme !== "exact") {
    issues.push(`Unsupported x402 scheme: ${challenge.scheme}`);
  }
  if (!allowedChainIds.includes(challenge.chainId)) {
    issues.push(`Disallowed chainId: ${challenge.chainId}`);
  }
  if (requireNativeUSDC) {
    const expectedUsdc =
      challenge.chainId === 43113
        ? AVAX_NETWORKS.fuji.usdcAddress
        : AVAX_NETWORKS.cchain.usdcAddress;
    if (normalizeAddress(challenge.asset) !== normalizeAddress(expectedUsdc)) {
      issues.push(`Asset ${challenge.asset} does not match native Avalanche USDC ${expectedUsdc}`);
    }
  }
  if (challenge.amount <= 0n) {
    issues.push("Amount must be positive");
  }
  if (challenge.expiresAt <= nowSeconds) {
    issues.push(`Challenge expired at ${challenge.expiresAt} (now ${nowSeconds})`);
  }
  return { valid: issues.length === 0, issues };
}

export function formatHttp402PaymentHeader({ scheme = "exact", network, payload, signature }) {
  const envelope = {
    x402Version: 1,
    scheme,
    network,
    payload,
    signature,
  };
  return Buffer.from(JSON.stringify(envelope), "utf8").toString("base64");
}

// -----------------------------------------------------------------------------
// Deterministic Policy Simulator (Exact Mirror of AvaxGuardPolicyVault.sol)
// -----------------------------------------------------------------------------

export class AvaxGuardPolicySimulator {
  constructor({
    chainId = 43114,
    vaultAddress = "0x4020000000000000000000000000000000043114",
    owner,
    guardian,
    vaultBalanceUSDC = 0n,
    nowSeconds = Math.floor(Date.now() / 1000),
  }) {
    this.chainId = Number(chainId);
    this.vaultAddress = normalizeAddress(vaultAddress);
    this.owner = normalizeAddress(owner);
    this.guardian = normalizeAddress(guardian);
    this.vaultBalance = BigInt(vaultBalanceUSDC);
    this.nowSeconds = Number(nowSeconds);
    this.paused = false;
    this.pauseReason = "";
    this.policies = new Map();
    this.merchantAllowlist = new Map(); // agent -> Set(merchant)
    this.subnetAllowlist = new Map(); // agent -> Set(subnetId)
    this.usedNonces = new Map(); // agent -> Set(nonce)
    this.hourlyBuckets = new Map(); // agent -> Array(24) of { hourIndex, spent }
    this.warpReceipts = new Map();
    this.ledger = [];
  }

  advanceTime(deltaSeconds) {
    if (deltaSeconds < 0) throw new Error("Cannot rewind time");
    this.nowSeconds += Number(deltaSeconds);
    return this.nowSeconds;
  }

  setAgentPolicy(agent, policy) {
    const key = normalizeAddress(agent);
    const perTxCap = BigInt(policy.perTxCap);
    const rolling24hCap = BigInt(policy.rolling24hCap);
    if (perTxCap <= 0n || rolling24hCap <= 0n || perTxCap > rolling24hCap) {
      throw new Error("InvalidPolicyCaps");
    }
    this.policies.set(key, {
      active: Boolean(policy.active),
      perTxCap,
      rolling24hCap,
      expiresAt: Number(policy.expiresAt || 0),
      enforceMerchantAllowlist: Boolean(policy.enforceMerchantAllowlist),
      enforceSubnetAllowlist: Boolean(policy.enforceSubnetAllowlist),
    });
  }

  setMerchantAllowlist(agent, merchant, allowed) {
    const a = normalizeAddress(agent);
    const m = normalizeAddress(merchant);
    if (!this.merchantAllowlist.has(a)) this.merchantAllowlist.set(a, new Set());
    if (allowed) this.merchantAllowlist.get(a).add(m);
    else this.merchantAllowlist.get(a).delete(m);
  }

  setSubnetAllowlist(agent, subnetId, allowed) {
    const a = normalizeAddress(agent);
    const s = subnetId.toLowerCase();
    if (!this.subnetAllowlist.has(a)) this.subnetAllowlist.set(a, new Set());
    if (allowed) this.subnetAllowlist.get(a).add(s);
    else this.subnetAllowlist.get(a).delete(s);
  }

  getRolling24hSpent(agent) {
    const a = normalizeAddress(agent);
    const buckets = this.hourlyBuckets.get(a);
    if (!buckets) return 0n;
    const currentHour = Math.floor(this.nowSeconds / 3600) + 1;
    let total = 0n;
    for (const b of buckets) {
      if (b && b.hourIndex !== 0 && b.hourIndex + 24 > currentHour && b.hourIndex <= currentHour) {
        total += b.spent;
      }
    }
    return total;
  }

  simulatePolicyCheck({
    agent,
    merchant,
    amount,
    nonce,
    validAfter,
    validBefore,
    targetSubnetId,
  }) {
    const a = normalizeAddress(agent);
    const m = normalizeAddress(merchant);
    const amt = BigInt(amount);
    const n = nonce.toLowerCase();
    const s = targetSubnetId.toLowerCase();

    const policy = this.policies.get(a);
    const spent24h = this.getRolling24hSpent(a);
    const cap = policy ? policy.rolling24hCap : 0n;
    const remaining24h = cap > spent24h ? cap - spent24h : 0n;

    const fail = (reasonCode) => ({
      allowed: false,
      reasonCode,
      reasonLabel: REASON_LABELS[reasonCode],
      remaining24h,
      spent24h,
    });

    if (this.paused) return fail(REASON_CODES.VAULT_PAUSED);
    if (!policy || !policy.active) return fail(REASON_CODES.POLICY_INACTIVE);
    if (policy.expiresAt !== 0 && this.nowSeconds > policy.expiresAt) {
      return fail(REASON_CODES.POLICY_EXPIRED);
    }
    if (amt <= 0n) return fail(REASON_CODES.ZERO_AMOUNT);
    if (m === "0x0000000000000000000000000000000000000000") {
      return fail(REASON_CODES.ZERO_MERCHANT);
    }
    if (this.usedNonces.get(a)?.has(n)) return fail(REASON_CODES.NONCE_REPLAYED);
    if (this.nowSeconds < Number(validAfter)) return fail(REASON_CODES.AUTH_NOT_YET_VALID);
    if (this.nowSeconds > Number(validBefore)) return fail(REASON_CODES.AUTH_EXPIRED);
    if (amt > policy.perTxCap) return fail(REASON_CODES.PER_TX_CAP_EXCEEDED);
    if (policy.enforceMerchantAllowlist && !this.merchantAllowlist.get(a)?.has(m)) {
      return fail(REASON_CODES.MERCHANT_NOT_ALLOWLISTED);
    }
    if (policy.enforceSubnetAllowlist && !this.subnetAllowlist.get(a)?.has(s)) {
      return fail(REASON_CODES.SUBNET_NOT_ALLOWLISTED);
    }
    if (amt > remaining24h) return fail(REASON_CODES.ROLLING_24H_CAP_EXCEEDED);
    if (amt > this.vaultBalance) return fail(REASON_CODES.INSUFFICIENT_VAULT_BALANCE);

    return {
      allowed: true,
      reasonCode: REASON_CODES.OK,
      reasonLabel: REASON_LABELS[REASON_CODES.OK],
      remaining24h,
      spent24h,
    };
  }

  settleX402(auth) {
    const check = this.simulatePolicyCheck(auth);
    if (!check.allowed) {
      return { settled: false, ...check, warpReceiptHash: null };
    }

    const a = normalizeAddress(auth.agent);
    const m = normalizeAddress(auth.merchant);
    const amt = BigInt(auth.amount);
    const n = auth.nonce.toLowerCase();
    const s = auth.targetSubnetId.toLowerCase();
    const resHash = /^0x[0-9a-fA-F]{64}$/.test(auth.resourceHash)
      ? auth.resourceHash.toLowerCase()
      : keccak256Hex(String(auth.resourceHash));

    if (!this.usedNonces.has(a)) this.usedNonces.set(a, new Set());
    this.usedNonces.get(a).add(n);

    if (!this.hourlyBuckets.has(a)) {
      this.hourlyBuckets.set(
        a,
        Array.from({ length: 24 }, () => ({ hourIndex: 0, spent: 0n }))
      );
    }
    const currentHour = Math.floor(this.nowSeconds / 3600) + 1;
    const slot = currentHour % 24;
    const bucket = this.hourlyBuckets.get(a)[slot];
    if (bucket.hourIndex === currentHour) {
      bucket.spent += amt;
    } else {
      bucket.hourIndex = currentHour;
      bucket.spent = amt;
    }

    this.vaultBalance -= amt;

    const receiptEncoded =
      "0x" +
      encodeBytes32Word(WARP_RECEIPT_TAG) +
      encodeUint256Word(this.chainId) +
      encodeAddressWord(this.vaultAddress) +
      encodeAddressWord(a) +
      encodeAddressWord(m) +
      encodeUint256Word(amt) +
      encodeBytes32Word(n) +
      encodeBytes32Word(resHash) +
      encodeBytes32Word(s) +
      encodeUint256Word(this.nowSeconds);
    const warpReceiptHash = keccak256Hex(receiptEncoded, { hexInput: true });

    const spentAfter = this.getRolling24hSpent(a);
    const cap = this.policies.get(a).rolling24hCap;
    const remainingAfter = cap > spentAfter ? cap - spentAfter : 0n;

    const entry = {
      timestamp: this.nowSeconds,
      agent: a,
      merchant: m,
      amount: amt,
      nonce: n,
      resourceHash: resHash,
      targetSubnetId: s,
      warpReceiptHash,
      remaining24h: remainingAfter,
    };
    this.warpReceipts.set(warpReceiptHash, entry);
    this.ledger.push(entry);

    return {
      settled: true,
      allowed: true,
      reasonCode: REASON_CODES.OK,
      reasonLabel: REASON_LABELS[REASON_CODES.OK],
      warpReceiptHash,
      remaining24h: remainingAfter,
      spent24h: spentAfter,
    };
  }

  emergencyPause(caller, reason = "Guardian emergency freeze") {
    const c = normalizeAddress(caller);
    if (c !== this.guardian && c !== this.owner) {
      throw new Error("UnauthorizedGuardianOrOwner");
    }
    this.paused = true;
    this.pauseReason = reason;
    return { paused: true, by: c, reason };
  }

  unpause(caller) {
    const c = normalizeAddress(caller);
    if (c !== this.owner) throw new Error("UnauthorizedOwner");
    this.paused = false;
    this.pauseReason = "";
    return { paused: false, by: c };
  }

  coldEvacuate(caller, coldWallet) {
    const c = normalizeAddress(caller);
    if (c !== this.owner) throw new Error("UnauthorizedOwner");
    const target = normalizeAddress(coldWallet);
    const swept = this.vaultBalance;
    this.vaultBalance = 0n;
    return { swept, coldWallet: target };
  }
}
