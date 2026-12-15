// The duplicate attack and its neighbours, sent to one bundler: each
// operation's answer, how many simulations the bundler ran for it (the
// debug_traceCall requests it sent to the chain, counted by the proxy that
// skandha/run.py puts between them), then a bundle, what was included, and
// the paymaster's ERC-7562 reputation afterwards. Then a flood: ten fresh
// accounts under one ticket, and a second bundle.
//
// node src/attacks.ts SETUP_JSON CHAIN_RPC BUNDLER_RPC PROXY_COUNTS_URL OUT_JSON
//
// Every operation is a stealth account's first, with its EIP-7702
// authorization; the accounts hold a token and no ether.

import { writeFileSync } from "node:fs";
import {
  type Address,
  type Hex,
  createPublicClient,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  toBytes,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  Bundler,
  DEFAULT_GAS,
  TOKEN_ABI,
  type Stealth,
  type UserOp,
  authorize,
  build,
  loadSetup,
  paymasterData,
  signHash,
  transferCall,
} from "./op.ts";

const [setupPath, chainUrl, bundlerUrl, countsUrl, outPath] = process.argv.slice(2);
const setup = loadSetup(setupPath);
const client = createPublicClient({ transport: http(chainUrl) });
const bundler = new Bundler(bundlerUrl);
const chainId = await client.getChainId();
const receiver: Address = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";

async function traces(): Promise<number> {
  const c = (await (await fetch(countsUrl)).json()) as Record<string, number>;
  return c.debug_traceCall ?? 0;
}

// A call that succeeds for an account that holds nothing: it reads its own
// token balance.
function balanceCall(account: Address): Hex {
  const inner = encodeFunctionData({ abi: TOKEN_ABI, functionName: "balanceOf", args: [account] });
  return encodeFunctionData({
    abi: parseAbi(["function execute(address target, uint256 value, bytes data)"]),
    functionName: "execute",
    args: [setup.token, 0n, inner],
  });
}

async function op(i: number | Stealth, t: number | null, fee = DEFAULT_GAS) {
  const s = typeof i === "number" ? setup.stealth[i] : i;
  const auth = await authorize(client, s.key, setup.delegate, chainId);
  return build(client, {
    setup,
    sender: s,
    nonce: 0n,
    callData:
      typeof i === "number" ? transferCall(s.address, setup.token, receiver, 10n ** 18n) : balanceCall(s.address),
    ticket: t === null ? undefined : setup.tickets[t],
    gas: fee,
    auth,
  });
}

interface Sent {
  name: string;
  what: string;
  accepted: boolean;
  user_op_hash?: Hex;
  error?: { code: number; message: string; data?: unknown };
  simulations: number;
}

const sent: Sent[] = [];
async function send(name: string, what: string, o: UserOp): Promise<Sent> {
  const before = await traces();
  let r: Sent;
  try {
    const h = await bundler.call<Hex>("eth_sendUserOperation", [o, setup.entryPoint]);
    r = { name, what, accepted: true, user_op_hash: h, simulations: 0 };
  } catch (e) {
    const rpc = (e as any).rpc ?? { code: 0, message: String(e) };
    r = { name, what, accepted: false, error: { code: rpc.code, message: rpc.message, data: rpc.data }, simulations: 0 };
  }
  r.simulations = (await traces()) - before;
  sent.push(r);
  console.log(JSON.stringify(r));
  return r;
}

const flip = (h: Hex, at: number): Hex => {
  const b = Buffer.from(h.slice(2), "hex");
  b[at] ^= 0x01;
  return `0x${b.toString("hex")}`;
};

// A: a valid key-mode ticket.
const a = await op(1, 1);
await send("valid", "stealth 1, key-mode ticket 1", a.op);

// B: the ticket's holder sends a second operation under ticket 1, from
// another account; kappa signs it.
const b = await op(2, 1);
await send("duplicate", "stealth 2, key-mode ticket 1 again, signed by its kappa", b.op);

// C: the holder re-prices its own operation: same sender and nonce.
const bumped = { ...DEFAULT_GAS, maxFeePerGas: 7_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n };
const c = await op(1, 1, bumped);
await send("replacement", "stealth 1, ticket 1, same nonce, higher fee", c.op);

// D: a third party copies ticket 2 and its binding from an operation it
// saw (stealth 4's, never sent) into its own (stealth 3's).
const d = await op(3, 2);
const seen = await op(4, 2);
d.op.paymasterData = seen.op.paymasterData;
await send("copy", "stealth 3, ticket 2's pay and binding copied from stealth 4's operation", d.op);

// E: a junk ticket: ticket 3 with rho changed, bound by its kappa.
const e = await op(5, 3);
const junkPay = flip(setup.tickets[3].pay, 21);
e.op.paymasterData = paymasterData(junkPay, await signHash(setup.tickets[3].kappaSecret, e.hash));
await send("junk", "stealth 5, ticket 3 with rho changed, bound by its kappa", e.op);

// F: a valid ticket under an operation that fails simulation (the account
// signature is another key's), then the same operation signed properly.
const f = await op(6, 4);
const badSig = { ...f.op, signature: await signHash(setup.stealth[0].key, f.hash) };
await send("fails-simulation", "stealth 6, ticket 4, account signature by another key", badSig);
await send("after-failed-simulation", "stealth 6, ticket 4, signed properly", f.op);

// G: the slot-mode ticket for stealth 7 at nonce 0, first from another
// account (stealth 4, whose operation in D was never sent), then from its own.
const gOther = await op(4, 12);
await send("slot-other-sender", "stealth 4, slot-mode ticket 12 (made for stealth 7)", gOther.op);
const g = await op(7, 12);
await send("slot-valid", "stealth 7, slot-mode ticket 12", g.op);

const receipts = new Map<Hex, any>();
const bundleErrors: string[] = [];

// Bundles until every accepted operation of `round` has a receipt, or the
// bundler stops including anything new; then reports the round.
async function bundle(round: Sent[]) {
  const mempoolBefore = (await bundler.call<any[]>("debug_bundler_dumpMempool", [setup.entryPoint])).length;
  const accepted = new Set(round.filter((s) => s.accepted).map((s) => s.user_op_hash!));
  const found = () => [...accepted].filter((h) => receipts.has(h)).length;
  for (let i = 0; i < 40 && found() < accepted.size; i++) {
    if (i % 5 === 0) {
      try {
        await bundler.call("debug_bundler_sendBundleNow", []);
      } catch (err) {
        bundleErrors.push(String((err as Error).message));
      }
    }
    for (const h of accepted) {
      if (receipts.has(h)) continue;
      const r = await bundler.call("eth_getUserOperationReceipt", [h]).catch(() => null);
      if (r) receipts.set(h, r);
    }
    await new Promise((res) => setTimeout(res, 300));
  }
  const reputation = await bundler.call<any[]>("debug_bundler_dumpReputation", [setup.entryPoint]);
  const mempoolAfter = await bundler.call<any[]>("debug_bundler_dumpMempool", [setup.entryPoint]);
  return {
    sent: round.map((s) => {
      const r = s.user_op_hash ? receipts.get(s.user_op_hash) : undefined;
      return { ...s, included: r ? { success: r.success, transaction: r.receipt.transactionHash } : null };
    }),
    mempool_before_bundling: mempoolBefore,
    mempool_after_bundling: mempoolAfter.length,
    paymaster_reputation:
      reputation.find((r) => String(r.address).toLowerCase() === setup.paymaster.toLowerCase()) ?? null,
  };
}

const first = await bundle(sent.splice(0));

// H: the flood. Ten fresh accounts, which hold nothing, each send an
// operation under the one key-mode ticket 5, each signed by its kappa. Their
// call reads a balance, so that an included one succeeds.
const FLOOD = 10;
for (let i = 0; i < FLOOD; i++) {
  const key = keccak256(toBytes(`eth-blind-gas phase 3: flood account ${i}`));
  const account: Stealth = { address: privateKeyToAccount(key).address, key };
  const h = await op(account, 5);
  await send(`flood-${i}`, `fresh account ${i}, key-mode ticket 5`, h.op);
}
const flood = await bundle(sent.splice(0));

const out = {
  paymaster: setup.paymaster,
  first_round: first,
  flood: { accounts: FLOOD, ticket: 5, ...flood },
  bundle_errors: [...new Set(bundleErrors)],
};
writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
