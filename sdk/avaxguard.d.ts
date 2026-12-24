export interface AvalancheNetworkConfig {
  readonly key: "cchain" | "fuji";
  readonly name: string;
  readonly caip2: string;
  readonly chainId: number;
  readonly rpcUrl: string;
  readonly explorerUrl: string;
  readonly usdcAddress: `0x${string}`;
  readonly usdcName: string;
  readonly usdcVersion: string;
  readonly usdcDecimals: 6;
  readonly usdcDomainSeparator?: `0x${string}`;
  readonly subnetLabel: string;
}

export declare const AVAX_NETWORKS: {
  readonly cchain: AvalancheNetworkConfig;
  readonly fuji: AvalancheNetworkConfig;
};

export declare const REASON_CODES: {
  readonly OK: 0;
  readonly VAULT_PAUSED: 100;
  readonly POLICY_INACTIVE: 101;
  readonly POLICY_EXPIRED: 102;
  readonly ZERO_AMOUNT: 103;
  readonly ZERO_MERCHANT: 104;
  readonly NONCE_REPLAYED: 105;
  readonly AUTH_NOT_YET_VALID: 106;
  readonly AUTH_EXPIRED: 107;
  readonly PER_TX_CAP_EXCEEDED: 108;
  readonly MERCHANT_NOT_ALLOWLISTED: 109;
  readonly SUBNET_NOT_ALLOWLISTED: 110;
  readonly ROLLING_24H_CAP_EXCEEDED: 111;
  readonly INSUFFICIENT_VAULT_BALANCE: 112;
};

export declare const REASON_LABELS: Record<number, string>;

export declare const EIP712_DOMAIN_TYPEHASH: `0x${string}`;
export declare const X402_AUTHORIZATION_TYPEHASH: `0x${string}`;
export declare const TRANSFER_WITH_AUTHORIZATION_TYPEHASH: `0x${string}`;
export declare const RECEIVE_WITH_AUTHORIZATION_TYPEHASH: `0x${string}`;
export declare const WARP_RECEIPT_TAG: `0x${string}`;

export declare function keccak256Hex(
  input: Uint8Array | string,
  opts?: { hexInput?: boolean }
): `0x${string}`;
export declare function hexToBytes(hex: string): Uint8Array;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function normalizeAddress(addr: string): `0x${string}`;
export declare function randomNonce32(): `0x${string}`;
export declare function parseUSDC(humanAmount: string | number): bigint;
export declare function formatUSDC(microUnits: bigint | number | string): string;

export declare function computeEip712DomainSeparator(domain: {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: string;
}): `0x${string}`;

export declare function computeEip712Digest(
  domainSeparator: string,
  structHash: string
): `0x${string}`;

export interface X402AuthorizationInput {
  agent: string;
  merchant: string;
  amount: bigint | number | string;
  validAfter: bigint | number | string;
  validBefore: bigint | number | string;
  nonce?: string;
  resourceHash: string;
  targetSubnetId: string;
}

export interface Eip712TypedDataResult {
  domain: {
    name: string;
    version: string;
    chainId: number;
    verifyingContract: string;
  };
  primaryType: string;
  types: Record<string, Array<{ name: string; type: string }>>;
  message: Record<string, string>;
  domainSeparator: `0x${string}`;
  structHash: `0x${string}`;
  digest: `0x${string}`;
}

export declare function buildX402TypedData(params: {
  chainId?: number;
  vaultAddress: string;
  authorization: X402AuthorizationInput;
}): Eip712TypedDataResult;

export declare function buildUSDC3009TypedData(params: {
  chainId?: number;
  usdcAddress?: string;
  method?: "TransferWithAuthorization" | "ReceiveWithAuthorization";
  from: string;
  to: string;
  value: bigint | number | string;
  validAfter: bigint | number | string;
  validBefore: bigint | number | string;
  nonce?: string;
}): Eip712TypedDataResult;

export interface ParsedHttp402Challenge {
  scheme: string;
  network: string;
  chainId: number;
  asset: string;
  merchant: string;
  amount: bigint;
  amountFormatted: string;
  resource: string;
  resourceHash: `0x${string}`;
  targetSubnetId: `0x${string}`;
  expiresAt: number;
  nonce: string | null;
}

export declare function parseHttp402Header(headerValue: string): ParsedHttp402Challenge;

export declare function verifyHttp402Challenge(
  challenge: ParsedHttp402Challenge,
  options?: {
    allowedChainIds?: number[];
    requireNativeUSDC?: boolean;
    nowSeconds?: number;
  }
): { valid: boolean; issues: string[] };

export declare function formatHttp402PaymentHeader(params: {
  scheme?: string;
  network: string;
  payload: Record<string, unknown>;
  signature: string;
}): string;

export interface PolicySimulationResult {
  allowed: boolean;
  reasonCode: number;
  reasonLabel: string;
  remaining24h: bigint;
  spent24h: bigint;
}

export interface SettlementResult extends PolicySimulationResult {
  settled: boolean;
  warpReceiptHash: `0x${string}` | null;
}

export declare class AvaxGuardPolicySimulator {
  chainId: number;
  vaultAddress: `0x${string}`;
  owner: `0x${string}`;
  guardian: `0x${string}`;
  vaultBalance: bigint;
  nowSeconds: number;
  paused: boolean;
  pauseReason: string;
  warpReceipts: Map<string, Record<string, unknown>>;
  ledger: Array<Record<string, unknown>>;

  constructor(config: {
    chainId?: number;
    vaultAddress?: string;
    owner: string;
    guardian: string;
    vaultBalanceUSDC?: bigint | number | string;
    nowSeconds?: number;
  });

  advanceTime(deltaSeconds: number): number;
  setAgentPolicy(
    agent: string,
    policy: {
      active: boolean;
      perTxCap: bigint | number | string;
      rolling24hCap: bigint | number | string;
      expiresAt?: number;
      enforceMerchantAllowlist?: boolean;
      enforceSubnetAllowlist?: boolean;
    }
  ): void;
  setMerchantAllowlist(agent: string, merchant: string, allowed: boolean): void;
  setSubnetAllowlist(agent: string, subnetId: string, allowed: boolean): void;
  getRolling24hSpent(agent: string): bigint;
  simulatePolicyCheck(auth: {
    agent: string;
    merchant: string;
    amount: bigint | number | string;
    nonce: string;
    validAfter: number;
    validBefore: number;
    targetSubnetId: string;
  }): PolicySimulationResult;
  settleX402(auth: {
    agent: string;
    merchant: string;
    amount: bigint | number | string;
    nonce: string;
    validAfter: number;
    validBefore: number;
    resourceHash: string;
    targetSubnetId: string;
  }): SettlementResult;
  emergencyPause(caller: string, reason?: string): { paused: true; by: string; reason: string };
  unpause(caller: string): { paused: false; by: string };
  coldEvacuate(caller: string, coldWallet: string): { swept: bigint; coldWallet: string };
}
