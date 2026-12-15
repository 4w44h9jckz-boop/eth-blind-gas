// Building, hashing and signing EntryPoint v0.9.0 user operations paid by a
// ticket (docs/spec/06-route-4337.md), in the unpacked form a bundler's RPC
// takes (ERC-4337, eth_sendUserOperation).

import { readFileSync } from "node:fs";
import {
  type Address,
  type Hex,
  type PublicClient,
  concat,
  encodeFunctionData,
  numberToHex,
  pad,
  parseAbi,
  size,
} from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";

export const MAGIC: Hex = "0x22e325a297439656";

export interface Ticket {
  mode: number;
  sender: Address;
  nonce: bigint;
  kappaSecret: Hex;
  kappa: Address;
  pay: Hex;
}

export interface Stealth {
  address: Address;
  key: Hex;
}

export interface Setup {
  entryPoint: Address;
  issuer: Address;
  paymaster: Address;
  delegate: Address;
  token: Address;
  chi: Hex;
  denomination: bigint;
  windowStart: bigint;
  windowEnd: bigint;
  initCodeHash4337: Hex;
  pk: Hex;
  stealth: Stealth[];
  tickets: Ticket[];
}

/** Reads target/phase-3/setup.json, as contracts/script/Phase3.s.sol wrote it. */
export function loadSetup(path: string): Setup {
  const d = JSON.parse(readFileSync(path, "utf8"));
  const big = (x: unknown) => BigInt(String(x));
  const stealth = Object.entries(d.stealth as Record<string, any>)
    .sort(([a], [b]) => Number(a) - Number(b))
    .map(([, s]) => ({
      address: s.address as Address,
      key: pad(numberToHex(big(s.key)), { size: 32 }),
    }));
  const tickets = Object.entries(d.tickets as Record<string, any>)
    .sort(([a], [b]) => Number(a) - Number(b))
    .map(([, t]) => ({
      mode: Number(t.mode),
      sender: t.sender as Address,
      nonce: big(t.nonce),
      kappaSecret: t.kappa_secret as Hex,
      kappa: t.kappa as Address,
      pay: t.pay as Hex,
    }));
  return {
    entryPoint: d.entry_point,
    issuer: d.issuer,
    paymaster: d.paymaster,
    delegate: d.delegate,
    token: d.token,
    chi: d.chi,
    denomination: big(d.denomination),
    windowStart: big(d.window_start),
    windowEnd: big(d.window_end),
    initCodeHash4337: d.init_code_hash_4337,
    pk: d.pk,
    stealth,
    tickets,
  };
}

export interface Gas {
  verificationGasLimit: bigint;
  callGasLimit: bigint;
  preVerificationGas: bigint;
  paymasterVerificationGasLimit: bigint;
  paymasterPostOpGasLimit: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export const DEFAULT_GAS: Gas = {
  verificationGasLimit: 100_000n,
  callGasLimit: 100_000n,
  preVerificationGas: 100_000n,
  paymasterVerificationGasLimit: 300_000n,
  paymasterPostOpGasLimit: 80_000n,
  maxFeePerGas: 5_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
};

export interface Eip7702Auth {
  chainId: Hex;
  address: Address;
  nonce: Hex;
  yParity: Hex;
  r: Hex;
  s: Hex;
}

/** The unpacked user operation, with every number as a hex quantity. */
export interface UserOp {
  sender: Address;
  nonce: Hex;
  factory?: Address;
  factoryData?: Hex;
  callData: Hex;
  callGasLimit: Hex;
  verificationGasLimit: Hex;
  preVerificationGas: Hex;
  maxFeePerGas: Hex;
  maxPriorityFeePerGas: Hex;
  paymaster?: Address;
  paymasterVerificationGasLimit?: Hex;
  paymasterPostOpGasLimit?: Hex;
  paymasterData?: Hex;
  signature: Hex;
  eip7702Auth?: Eip7702Auth;
}

const EP_ABI = parseAbi([
  "struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }",
  "function getUserOpHash(PackedUserOperation userOp) view returns (bytes32)",
  "function balanceOf(address account) view returns (uint256)",
  "function getNonce(address sender, uint192 key) view returns (uint256)",
]);

const ACCOUNT_ABI = parseAbi(["function execute(address target, uint256 value, bytes data)"]);
const TOKEN_ABI = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function balanceOf(address account) view returns (uint256)",
]);

export { EP_ABI, TOKEN_ABI };

/**
 * The 0x7702 marker: an EIP-7702 account. A bundler takes it as the factory,
 * and initCode is the marker padded with zeros to 20 bytes.
 */
export const INITCODE_7702 = "0x7702" as Address;

function packUint(hi: bigint, lo: bigint): Hex {
  return pad(numberToHex((hi << 128n) | lo), { size: 32 });
}

/** paymasterData: the ticket's pay bytes, then kappa's signature as v0.9's suffix. */
export function paymasterData(pay: Hex, binding: Hex): Hex {
  return concat([pay, binding, pad(numberToHex(size(binding)), { size: 2 }), MAGIC]);
}

export function pack(op: UserOp) {
  const paymasterAndData =
    op.paymaster == null
      ? ("0x" as Hex)
      : concat([
          op.paymaster,
          pad(op.paymasterVerificationGasLimit!, { size: 16 }),
          pad(op.paymasterPostOpGasLimit!, { size: 16 }),
          op.paymasterData ?? "0x",
        ]);
  return {
    sender: op.sender,
    nonce: BigInt(op.nonce),
    initCode:
      op.factory == null
        ? ("0x" as Hex)
        : concat([pad(op.factory, { dir: "right", size: 20 }), op.factoryData ?? "0x"]),
    callData: op.callData,
    accountGasLimits: packUint(BigInt(op.verificationGasLimit), BigInt(op.callGasLimit)),
    preVerificationGas: BigInt(op.preVerificationGas),
    gasFees: packUint(BigInt(op.maxPriorityFeePerGas), BigInt(op.maxFeePerGas)),
    paymasterAndData,
    signature: op.signature,
  };
}

/**
 * userOpHash, from the EntryPoint itself. For an EIP-7702 operation whose
 * authorization is not yet on chain, the account's code is overridden with
 * its delegation, as the EntryPoint reads the delegate from it.
 */
export async function userOpHash(client: PublicClient, entryPoint: Address, op: UserOp): Promise<Hex> {
  const data = encodeFunctionData({ abi: EP_ABI, functionName: "getUserOpHash", args: [pack(op)] });
  const override =
    op.eip7702Auth == null
      ? undefined
      : { [op.sender]: { code: concat(["0xef0100", op.eip7702Auth.address]) } };
  const params: unknown[] = [{ to: entryPoint, data }, "latest"];
  if (override) params.push(override);
  return (await client.request({ method: "eth_call", params } as any)) as Hex;
}

/** A raw signature over a 32-byte hash: r || s || v, v in {27, 28}. */
export async function signHash(key: Hex, hash: Hex): Promise<Hex> {
  return (await sign({ hash, privateKey: key, to: "hex" })) as Hex;
}

export async function authorize(client: PublicClient, key: Hex, delegate: Address, chainId: number) {
  const account = privateKeyToAccount(key);
  const nonce = await client.getTransactionCount({ address: account.address });
  const a = await account.signAuthorization({ address: delegate, chainId, nonce });
  return {
    chainId: numberToHex(a.chainId),
    address: a.address,
    nonce: numberToHex(a.nonce),
    yParity: numberToHex(a.yParity ?? 0),
    r: a.r,
    s: a.s,
  } as Eip7702Auth;
}

export interface Build {
  setup: Setup;
  sender: Stealth;
  nonce: bigint;
  callData: Hex;
  ticket?: Ticket;
  gas?: Gas;
  auth?: Eip7702Auth;
}

/** Builds and signs an operation: kappa signs userOpHash, then the account. */
export async function build(client: PublicClient, b: Build): Promise<{ op: UserOp; hash: Hex }> {
  const g = b.gas ?? DEFAULT_GAS;
  const op: UserOp = {
    sender: b.sender.address,
    nonce: numberToHex(b.nonce),
    callData: b.callData,
    callGasLimit: numberToHex(g.callGasLimit),
    verificationGasLimit: numberToHex(g.verificationGasLimit),
    preVerificationGas: numberToHex(g.preVerificationGas),
    maxFeePerGas: numberToHex(g.maxFeePerGas),
    maxPriorityFeePerGas: numberToHex(g.maxPriorityFeePerGas),
    signature: "0x",
  };
  if (b.auth) {
    op.factory = INITCODE_7702;
    op.factoryData = "0x";
    op.eip7702Auth = b.auth;
  }
  if (b.ticket) {
    op.paymaster = b.setup.paymaster;
    op.paymasterVerificationGasLimit = numberToHex(g.paymasterVerificationGasLimit);
    op.paymasterPostOpGasLimit = numberToHex(g.paymasterPostOpGasLimit);
    // The binding's bytes and length do not enter the hash (06, section 2).
    op.paymasterData = paymasterData(b.ticket.pay, ("0x" + "00".repeat(65)) as Hex);
  }
  const hash = await userOpHash(client, b.setup.entryPoint, op);
  if (b.ticket) op.paymasterData = paymasterData(b.ticket.pay, await signHash(b.ticket.kappaSecret, hash));
  op.signature = await signHash(b.sender.key, hash);
  return { op, hash };
}

export function transferCall(account: Address, token: Address, to: Address, amount: bigint): Hex {
  const inner = encodeFunctionData({ abi: TOKEN_ABI, functionName: "transfer", args: [to, amount] });
  return encodeFunctionData({ abi: ACCOUNT_ABI, functionName: "execute", args: [token, 0n, inner] });
}

/** A minimal JSON-RPC client for the bundler. */
export class Bundler {
  private id = 0;
  url: string;
  constructor(url: string) {
    this.url = url;
  }
  async call<T = any>(method: string, params: unknown[]): Promise<T> {
    const res = await fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }),
    });
    const body = (await res.json()) as any;
    if (body.error) {
      const e = new Error(`${method}: ${body.error.message}`) as Error & { rpc?: unknown };
      e.rpc = body.error;
      throw e;
    }
    return body.result as T;
  }
}
