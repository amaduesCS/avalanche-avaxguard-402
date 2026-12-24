import test from "node:test";
import assert from "node:assert/strict";
import {
  AVAX_NETWORKS,
  REASON_CODES,
  AvaxGuardPolicySimulator,
  buildUSDC3009TypedData,
  buildX402TypedData,
  formatHttp402PaymentHeader,
  formatUSDC,
  keccak256Hex,
  parseHttp402Header,
  parseUSDC,
  randomNonce32,
  verifyHttp402Challenge,
} from "../sdk/avaxguard.mjs";

const OWNER = "0x1111111111111111111111111111111111111111";
const GUARDIAN = "0x2222222222222222222222222222222222222222";
const AGENT = "0x3333333333333333333333333333333333333333";
const MERCHANT = "0x4444444444444444444444444444444444444444";
const ROGUE = "0x9999999999999999999999999999999999999999";
const VAULT = "0x4020000000000000000000000000000000043114";
const COLD = "0xc01d000000000000000000000000000000000001";
const CCHAIN_SUBNET = keccak256Hex("AVALANCHE_C_CHAIN_43114");
const NOW = 1_766_550_000;

test("1. Pure-JS Keccak-256 matches authentic live Avalanche C-Chain native USDC DOMAIN_SEPARATOR", () => {
  const typed = buildUSDC3009TypedData({
    chainId: 43114,
    usdcAddress: AVAX_NETWORKS.cchain.usdcAddress,
    method: "TransferWithAuthorization",
    from: OWNER,
    to: MERCHANT,
    value: parseUSDC("4.25"),
    validAfter: NOW - 10,
    validBefore: NOW + 300,
    nonce: keccak256Hex("usdc-nonce-1"),
  });

  assert.equal(typed.domain.name, "USD Coin");
  assert.equal(typed.domain.version, "2");
  assert.equal(
    typed.domainSeparator,
    AVAX_NETWORKS.cchain.usdcDomainSeparator,
    "Computed EIP-712 domainSeparator must equal live on-chain C-Chain USDC DOMAIN_SEPARATOR()"
  );
  assert.match(typed.digest, /^0x[0-9a-f]{64}$/);

  const fujiTyped = buildUSDC3009TypedData({
    chainId: 43113,
    usdcAddress: AVAX_NETWORKS.fuji.usdcAddress,
    method: "ReceiveWithAuthorization",
    from: OWNER,
    to: VAULT,
    value: parseUSDC("10"),
    validAfter: NOW - 10,
    validBefore: NOW + 300,
    nonce: keccak256Hex("fuji-nonce-1"),
  });
  assert.equal(fujiTyped.domainSeparator, AVAX_NETWORKS.fuji.usdcDomainSeparator);
});

test("2. buildX402TypedData creates valid EIP-712 payload and deterministic digest", () => {
  const nonce = keccak256Hex("x402-typed-1");
  const first = buildX402TypedData({
    chainId: 43114,
    vaultAddress: VAULT,
    authorization: {
      agent: AGENT,
      merchant: MERCHANT,
      amount: parseUSDC("2.50"),
      validAfter: NOW - 5,
      validBefore: NOW + 120,
      nonce,
      resourceHash: "POST https://api.avax.tools/v1/infer",
      targetSubnetId: "AVALANCHE_C_CHAIN_43114",
    },
  });
  const second = buildX402TypedData({
    chainId: 43114,
    vaultAddress: VAULT,
    authorization: {
      agent: AGENT,
      merchant: MERCHANT,
      amount: 2_500_000n,
      validAfter: NOW - 5,
      validBefore: NOW + 120,
      nonce,
      resourceHash: "POST https://api.avax.tools/v1/infer",
      targetSubnetId: CCHAIN_SUBNET,
    },
  });

  assert.equal(first.primaryType, "X402Authorization");
  assert.equal(first.digest, second.digest);
  assert.equal(first.domain.name, "AvaxGuard402");
  assert.equal(first.message.amount, "2500000");
});

test("3. parseHttp402Header parses WWW-Authenticate x402 header format", () => {
  const header = `x402 scheme="exact", network="eip155:43114", asset="${AVAX_NETWORKS.cchain.usdcAddress}", payTo="${MERCHANT}", maxAmountRequired="3500000", resource="POST https://inference.avax.network/v1/chat", expiresAt="${NOW + 600}"`;
  const challenge = parseHttp402Header(header);

  assert.equal(challenge.chainId, 43114);
  assert.equal(challenge.amount, 3_500_000n);
  assert.equal(challenge.amountFormatted, "$3.5");
  assert.equal(challenge.merchant, MERCHANT);

  const check = verifyHttp402Challenge(challenge, { nowSeconds: NOW });
  assert.equal(check.valid, true);
  assert.deepEqual(check.issues, []);
});

test("4. parseHttp402Header parses Base64 JSON PAYMENT-REQUIRED header (Fuji & C-Chain)", () => {
  const rawObj = {
    x402Version: 1,
    accepts: [
      {
        scheme: "exact",
        network: "eip155:43113",
        asset: AVAX_NETWORKS.fuji.usdcAddress,
        payTo: MERCHANT,
        maxAmountRequired: "1.25",
        resource: "GET https://fuji-oracle.avax.tools/price",
        expiresAt: NOW + 120,
      },
    ],
  };
  const b64 = Buffer.from(JSON.stringify(rawObj), "utf8").toString("base64");
  const parsed = parseHttp402Header(b64);

  assert.equal(parsed.chainId, 43113);
  assert.equal(parsed.amount, 1_250_000n);
  const verdict = verifyHttp402Challenge(parsed, { nowSeconds: NOW });
  assert.equal(verdict.valid, true);
});

test("5. verifyHttp402Challenge rejects spoofed token contract and expired challenges", () => {
  const challenge = parseHttp402Header(
    `x402 scheme="exact", network="eip155:43114", asset="${ROGUE}", payTo="${MERCHANT}", maxAmountRequired="5000000", expiresAt="${NOW - 10}"`
  );
  const verdict = verifyHttp402Challenge(challenge, { nowSeconds: NOW });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.issues.length, 2);
});

test("6. formatHttp402PaymentHeader emits valid base64 x402 envelope", () => {
  const hdr = formatHttp402PaymentHeader({
    network: "eip155:43114",
    payload: { agent: AGENT, amount: "1000000" },
    signature: "0x" + "ab".repeat(65),
  });
  const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  assert.equal(decoded.x402Version, 1);
  assert.equal(decoded.network, "eip155:43114");
});

test("7. Simulator enforces safe settlement, Warp receipt creation, and replay nonce rejection", () => {
  const sim = new AvaxGuardPolicySimulator({
    owner: OWNER,
    guardian: GUARDIAN,
    vaultBalanceUSDC: parseUSDC("200"),
    nowSeconds: NOW,
  });
  sim.setAgentPolicy(AGENT, {
    active: true,
    perTxCap: parseUSDC("10"),
    rolling24hCap: parseUSDC("30"),
    expiresAt: NOW + 86400 * 7,
    enforceMerchantAllowlist: true,
    enforceSubnetAllowlist: true,
  });
  sim.setMerchantAllowlist(AGENT, MERCHANT, true);
  sim.setSubnetAllowlist(AGENT, CCHAIN_SUBNET, true);

  const auth = {
    agent: AGENT,
    merchant: MERCHANT,
    amount: parseUSDC("4.5"),
    nonce: keccak256Hex("sdk-replay-nonce"),
    validAfter: NOW - 10,
    validBefore: NOW + 300,
    resourceHash: keccak256Hex("POST /v1/infer"),
    targetSubnetId: CCHAIN_SUBNET,
  };

  const res1 = sim.settleX402(auth);
  assert.equal(res1.settled, true);
  assert.equal(res1.reasonCode, REASON_CODES.OK);
  assert.match(res1.warpReceiptHash, /^0x[0-9a-f]{64}$/);
  assert.equal(res1.remaining24h, parseUSDC("25.5"));

  // Replay exact same nonce -> blocked (105)
  const res2 = sim.settleX402(auth);
  assert.equal(res2.settled, false);
  assert.equal(res2.reasonCode, REASON_CODES.NONCE_REPLAYED);
});

test("8. Simulator blocks prompt-injection overspend and rogue merchants", () => {
  const sim = new AvaxGuardPolicySimulator({
    owner: OWNER,
    guardian: GUARDIAN,
    vaultBalanceUSDC: parseUSDC("500"),
    nowSeconds: NOW,
  });
  sim.setAgentPolicy(AGENT, {
    active: true,
    perTxCap: parseUSDC("10"),
    rolling24hCap: parseUSDC("50"),
    enforceMerchantAllowlist: true,
    enforceSubnetAllowlist: true,
  });
  sim.setMerchantAllowlist(AGENT, MERCHANT, true);
  sim.setSubnetAllowlist(AGENT, CCHAIN_SUBNET, true);

  const overspend = sim.simulatePolicyCheck({
    agent: AGENT,
    merchant: MERCHANT,
    amount: parseUSDC("25"),
    nonce: randomNonce32(),
    validAfter: NOW - 5,
    validBefore: NOW + 60,
    targetSubnetId: CCHAIN_SUBNET,
  });
  assert.equal(overspend.allowed, false);
  assert.equal(overspend.reasonCode, REASON_CODES.PER_TX_CAP_EXCEEDED);

  const rogueCheck = sim.simulatePolicyCheck({
    agent: AGENT,
    merchant: ROGUE,
    amount: parseUSDC("5"),
    nonce: randomNonce32(),
    validAfter: NOW - 5,
    validBefore: NOW + 60,
    targetSubnetId: CCHAIN_SUBNET,
  });
  assert.equal(rogueCheck.allowed, false);
  assert.equal(rogueCheck.reasonCode, REASON_CODES.MERCHANT_NOT_ALLOWLISTED);
});

test("9. Simulator sliding 24h window blocks exhaustion and resets cleanly after +24h", () => {
  const sim = new AvaxGuardPolicySimulator({
    owner: OWNER,
    guardian: GUARDIAN,
    vaultBalanceUSDC: parseUSDC("500"),
    nowSeconds: NOW,
  });
  sim.setAgentPolicy(AGENT, {
    active: true,
    perTxCap: parseUSDC("10"),
    rolling24hCap: parseUSDC("20"),
    enforceMerchantAllowlist: true,
    enforceSubnetAllowlist: true,
  });
  sim.setMerchantAllowlist(AGENT, MERCHANT, true);
  sim.setSubnetAllowlist(AGENT, CCHAIN_SUBNET, true);

  for (let i = 0; i < 2; i++) {
    const r = sim.settleX402({
      agent: AGENT,
      merchant: MERCHANT,
      amount: parseUSDC("10"),
      nonce: keccak256Hex(`cap-${i}`),
      validAfter: NOW - 5,
      validBefore: NOW + 600,
      resourceHash: keccak256Hex("POST /v1/pay"),
      targetSubnetId: CCHAIN_SUBNET,
    });
    assert.equal(r.settled, true);
  }

  const exhausted = sim.simulatePolicyCheck({
    agent: AGENT,
    merchant: MERCHANT,
    amount: parseUSDC("1"),
    nonce: keccak256Hex("cap-exhausted"),
    validAfter: NOW - 5,
    validBefore: NOW + 600,
    targetSubnetId: CCHAIN_SUBNET,
  });
  assert.equal(exhausted.allowed, false);
  assert.equal(exhausted.reasonCode, REASON_CODES.ROLLING_24H_CAP_EXCEEDED);
  assert.equal(exhausted.remaining24h, 0n);

  sim.advanceTime(86400);
  const afterReset = sim.simulatePolicyCheck({
    agent: AGENT,
    merchant: MERCHANT,
    amount: parseUSDC("8"),
    nonce: keccak256Hex("cap-reset"),
    validAfter: sim.nowSeconds - 5,
    validBefore: sim.nowSeconds + 600,
    targetSubnetId: CCHAIN_SUBNET,
  });
  assert.equal(afterReset.allowed, true);
  assert.equal(afterReset.remaining24h, parseUSDC("20"));
});

test("10. Simulator enforces Guardian 1-tx freeze + Owner-only unpause & cold evacuation", () => {
  const sim = new AvaxGuardPolicySimulator({
    owner: OWNER,
    guardian: GUARDIAN,
    vaultBalanceUSDC: parseUSDC("350"),
    nowSeconds: NOW,
  });
  sim.setAgentPolicy(AGENT, {
    active: true,
    perTxCap: parseUSDC("10"),
    rolling24hCap: parseUSDC("50"),
    enforceMerchantAllowlist: true,
    enforceSubnetAllowlist: true,
  });
  sim.setMerchantAllowlist(AGENT, MERCHANT, true);
  sim.setSubnetAllowlist(AGENT, CCHAIN_SUBNET, true);

  sim.emergencyPause(GUARDIAN, "Prompt injection anomaly");
  assert.equal(sim.paused, true);

  const blocked = sim.simulatePolicyCheck({
    agent: AGENT,
    merchant: MERCHANT,
    amount: parseUSDC("1"),
    nonce: randomNonce32(),
    validAfter: NOW - 5,
    validBefore: NOW + 60,
    targetSubnetId: CCHAIN_SUBNET,
  });
  assert.equal(blocked.reasonCode, REASON_CODES.VAULT_PAUSED);

  assert.throws(() => sim.unpause(GUARDIAN), /UnauthorizedOwner/);
  assert.throws(() => sim.coldEvacuate(GUARDIAN, ROGUE), /UnauthorizedOwner/);

  const evac = sim.coldEvacuate(OWNER, COLD);
  assert.equal(evac.swept, parseUSDC("350"));
  assert.equal(sim.vaultBalance, 0n);

  sim.unpause(OWNER);
  assert.equal(sim.paused, false);
  assert.equal(formatUSDC(evac.swept), "$350.00");
});
