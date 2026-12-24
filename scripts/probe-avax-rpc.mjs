#!/usr/bin/env node
/**
 * Read-only Live RPC Probe for Avalanche C-Chain (43114) and Fuji Testnet (43113).
 * Verifies live chainId, latest block height, native USDC contract bytecode,
 * ERC-20 metadata (name, symbol, decimals, version), and exact EIP-712 DOMAIN_SEPARATOR match.
 */

import { AVAX_NETWORKS, computeEip712DomainSeparator } from "../sdk/avaxguard.mjs";

const SELECTORS = {
  name: "0x06fdde03",
  symbol: "0x95d89b41",
  decimals: "0x313ce567",
  version: "0x54fd4d50",
  DOMAIN_SEPARATOR: "0x3644e515",
};

async function rpcCall(rpcUrl, method, params = []) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) {
    throw new Error(`RPC HTTP ${res.status} from ${rpcUrl}`);
  }
  const data = await res.json();
  if (data.error) {
    throw new Error(`RPC error (${method}): ${data.error.message}`);
  }
  return data.result;
}

function decodeAbiString(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length < 128) return "";
  const len = parseInt(clean.slice(64, 128), 16);
  const strHex = clean.slice(128, 128 + len * 2);
  return Buffer.from(strHex, "hex").toString("utf8");
}

function decodeAbiUint(hex) {
  return Number(BigInt(hex));
}

async function probeNetwork(net) {
  const [chainIdHex, blockHex, codeHex, nameHex, symbolHex, decimalsHex, versionHex, domainSepHex] =
    await Promise.all([
      rpcCall(net.rpcUrl, "eth_chainId"),
      rpcCall(net.rpcUrl, "eth_blockNumber"),
      rpcCall(net.rpcUrl, "eth_getCode", [net.usdcAddress, "latest"]),
      rpcCall(net.rpcUrl, "eth_call", [{ to: net.usdcAddress, data: SELECTORS.name }, "latest"]),
      rpcCall(net.rpcUrl, "eth_call", [{ to: net.usdcAddress, data: SELECTORS.symbol }, "latest"]),
      rpcCall(net.rpcUrl, "eth_call", [{ to: net.usdcAddress, data: SELECTORS.decimals }, "latest"]),
      rpcCall(net.rpcUrl, "eth_call", [{ to: net.usdcAddress, data: SELECTORS.version }, "latest"]),
      rpcCall(net.rpcUrl, "eth_call", [
        { to: net.usdcAddress, data: SELECTORS.DOMAIN_SEPARATOR },
        "latest",
      ]),
    ]);

  const chainId = Number(BigInt(chainIdHex));
  const latestBlock = Number(BigInt(blockHex));
  const bytecodeBytes = codeHex && codeHex !== "0x" ? (codeHex.length - 2) / 2 : 0;
  const name = decodeAbiString(nameHex);
  const symbol = decodeAbiString(symbolHex);
  const decimals = decodeAbiUint(decimalsHex);
  const version = decodeAbiString(versionHex);
  const onChainDomainSeparator = domainSepHex.toLowerCase();

  const sdkComputedDomainSeparator = computeEip712DomainSeparator({
    name,
    version,
    chainId,
    verifyingContract: net.usdcAddress,
  });

  if (chainId !== net.chainId) {
    throw new Error(`Expected chainId ${net.chainId}, got ${chainId}`);
  }
  if (bytecodeBytes === 0) {
    throw new Error(`No bytecode found at ${net.usdcAddress} on ${net.name}`);
  }
  if (onChainDomainSeparator !== sdkComputedDomainSeparator) {
    throw new Error(
      `DOMAIN_SEPARATOR mismatch on ${net.name}: chain=${onChainDomainSeparator} sdk=${sdkComputedDomainSeparator}`
    );
  }

  return {
    network: net.name,
    rpcUrl: net.rpcUrl,
    chainId,
    latestBlock,
    usdcAddress: net.usdcAddress,
    bytecodeBytes,
    tokenMetadata: { name, symbol, decimals, version },
    onChainDomainSeparator,
    sdkDomainSeparatorMatch: true,
  };
}

async function main() {
  const results = await Promise.all([
    probeNetwork(AVAX_NETWORKS.cchain),
    probeNetwork(AVAX_NETWORKS.fuji),
  ]);
  console.log(
    JSON.stringify(
      {
        probedAt: new Date().toISOString(),
        status: "VERIFIED_LIVE",
        networks: results,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error("Avalanche RPC probe failed:", err);
  process.exit(1);
});
