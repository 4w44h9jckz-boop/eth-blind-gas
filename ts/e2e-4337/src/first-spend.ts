// The stealth EIP-7702 first spend of docs/spec/06-route-4337.md, section 6,
// sent through a bundler: stealth account 0, which holds a token and no
// ether, moves the token in its first operation, paid by a key-mode ticket,
// with its EIP-7702 authorization in the bundle. Then its next operation is
// paid from the credit, with no ticket.
//
// node src/first-spend.ts SETUP_JSON CHAIN_RPC BUNDLER_RPC OUT_JSON
//
// If the bundler refuses the first operation, OUT_JSON holds its error.

import { writeFileSync } from "node:fs";
import { type Address, type Hex, createPublicClient, http } from "viem";
import { Bundler, EP_ABI, TOKEN_ABI, authorize, build, loadSetup, transferCall } from "./op.ts";

const [setupPath, chainUrl, bundlerUrl, outPath] = process.argv.slice(2);
const setup = loadSetup(setupPath);
const client = createPublicClient({ transport: http(chainUrl) });
const bundler = new Bundler(bundlerUrl);
const chainId = await client.getChainId();
const receiver: Address = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";

// The bundler sends a bundle only once its relayer's last one is mined, so
// the request is repeated until the operation's receipt appears.
async function waitReceipt(hash: Hex) {
  for (let i = 0; i < 100; i++) {
    if (i % 10 === 0) await bundler.call("debug_bundler_sendBundleNow", []);
    const r = await bundler.call("eth_getUserOperationReceipt", [hash]);
    if (r) return r;
    await new Promise((res) => setTimeout(res, 200));
  }
  throw new Error(`no receipt for ${hash}`);
}

async function state(a: Address) {
  return {
    ether_wei: (await client.getBalance({ address: a })).toString(),
    deposit_wei: (
      await client.readContract({ address: setup.entryPoint, abi: EP_ABI, functionName: "balanceOf", args: [a] })
    ).toString(),
    token: (
      await client.readContract({ address: setup.token, abi: TOKEN_ABI, functionName: "balanceOf", args: [a] })
    ).toString(),
    code: (await client.getCode({ address: a })) ?? "0x",
  };
}

const s = setup.stealth[0];
const t = setup.tickets[0];
const before = await state(s.address);
const auth = await authorize(client, s.key, setup.delegate, chainId);
const first = await build(client, {
  setup,
  sender: s,
  nonce: 0n,
  callData: transferCall(s.address, setup.token, receiver, 10n ** 18n),
  ticket: t,
  auth,
});
let sent: Hex;
try {
  sent = await bundler.call<Hex>("eth_sendUserOperation", [first.op, setup.entryPoint]);
} catch (e) {
  // A refusal is a result too: it is written down, not thrown.
  const out = { stealth_account: s.address, ticket_kappa: t.kappa, before, refused: (e as any).rpc ?? String(e) };
  writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}
const r1 = await waitReceipt(sent);
const afterFirst = await state(s.address);

const second = await build(client, {
  setup,
  sender: s,
  nonce: 1n,
  callData: transferCall(s.address, setup.token, receiver, 10n ** 18n),
});
const sent2 = await bundler.call<Hex>("eth_sendUserOperation", [second.op, setup.entryPoint]);
const r2 = await waitReceipt(sent2);
const afterSecond = await state(s.address);

const tx1 = await client.getTransaction({ hash: r1.receipt.transactionHash });
const out = {
  stealth_account: s.address,
  ticket_kappa: t.kappa,
  before,
  first: {
    user_op_hash: sent,
    hash_matches: sent === first.hash,
    success: r1.success,
    actual_gas_cost_wei: BigInt(r1.actualGasCost).toString(),
    bundle_tx_type: tx1.type,
    bundle_authorization_list_length: (tx1 as any).authorizationList?.length ?? 0,
    bundle_gas_used: BigInt(r1.receipt.gasUsed).toString(),
  },
  after_first: afterFirst,
  second: {
    user_op_hash: sent2,
    paymaster: r2.paymaster ?? null,
    success: r2.success,
    actual_gas_cost_wei: BigInt(r2.actualGasCost).toString(),
    bundle_gas_used: BigInt(r2.receipt.gasUsed).toString(),
  },
  after_second: afterSecond,
};
writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(out, null, 2));
