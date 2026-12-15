// Writes tickets made by the TypeScript implementation alone, for the Rust
// one to accept: a key dealt here (a random polynomial of degree t - 1,
// shares at index + 1), messages under that key, the quorums' answers, the
// tickets, a batch and a binding. Inputs come from keccak256 of a fixed seed
// and a counter, so the file is the same on every run.
//
//   node scripts/make-vectors.ts OUT [SEED]

import { writeFileSync } from 'node:fs';
import * as t from '../src/index.ts';

const out = process.argv[2];
if (!out) throw new Error('usage: make-vectors.ts OUT [SEED]');
const seedText = process.argv[3] ?? 'eth-blind-gas ts-made vectors v1';
const enc = new TextEncoder();
let counter = 0n;
function next(len: number): Uint8Array {
  const parts: Uint8Array[] = [];
  while (parts.length * 32 < len) {
    parts.push(t.keccak256(t.concat(enc.encode(seedText), t.toBytes(counter, 8))));
    counter++;
  }
  return t.concat(...parts).slice(0, len);
}
const scalar = (): bigint => t.toBigInt(next(64)) % t.R_ORDER;
const hex = t.hex;

const n = 5;
const threshold = 3;
const coeffs = Array.from({ length: threshold }, scalar);
const evalAt = (x: bigint): bigint => coeffs.reduceRight((acc, a) => (acc * x + a) % t.R_ORDER, 0n);
const shares = Array.from({ length: n }, (_, i) => ({ index: i, x: evalAt(BigInt(i + 1)) }));
const pk = t.encodeG2(t.G2.BASE.multiply(coeffs[0]));

const terms: t.KeyTerms = {
  chainId: t.toBytes(31337n, 32),
  issuer: next(20),
  scheme: 1,
  pk,
  start: 1767225600n,
  end: 1769904000n,
  denomination: t.toBytes(2_000_000_000_000_000n, 32),
  fee: t.toBytes(20_000_000_000_000n, 32),
};
const chi = t.chi(terms);

const quorums = [
  [0, 1, 2],
  [2, 3, 4],
  [4, 0, 3],
  [1, 3, 4],
];
const tickets = quorums.map((quorum, i) => {
  const seed = next(32);
  const payer = next(20);
  const slotMode = i % 2 === 1;
  const slot = slotMode ? { sender: next(20), nonce: next(32) } : null;
  const path = { chi, payer, mode: slotMode ? t.MODE_SLOT : t.MODE_KEY, index: BigInt(i * 7) };
  const s = t.derive(seed, path);
  const m = t.encodeMessage({ chi, payer, kappa: s.kappa, rho: s.rho, slot });
  const request = t.blind(m, s.r);
  const partials = quorum.map((index) => ({ index, s: t.answer(shares[index].x, request) }));
  const response = t.combine(partials);
  const sigma = t.encodeG1(t.unblind(response, s.r));
  if (t.verify(pk, m, sigma) !== null) throw new Error('a ticket made here does not verify');
  return {
    name: `${slotMode ? 'slot' : 'key'} mode, quorum ${quorum.join(' ')}`,
    seed: hex(seed),
    path: { chi: hex(chi), payer: hex(payer), mode: path.mode, index: Number(path.index) },
    slot: slot && { sender: hex(slot.sender), nonce: hex(slot.nonce) },
    kappa_secret: hex(s.kappaSecret),
    kappa: hex(s.kappa),
    r: hex(t.toBytes(s.r, 32)),
    rho: hex(s.rho),
    m: hex(m),
    request: hex(t.encodeG1(request)),
    quorum,
    partials: partials.map((p) => ({ index: p.index, s: hex(t.encodeG1(p.s)) })),
    response: hex(t.encodeG1(response)),
    sigma: hex(sigma),
    pay: hex(t.encodePay(path.mode, s.kappa, s.rho, sigma)),
  };
});

const items = tickets.map((x) => t.concat(t.unhex(x.m), t.unhex(x.sigma)));
// One bad item: ticket 1's message with ticket 2's signature.
const badItems = [...items];
badItems[1] = t.concat(t.unhex(tickets[1].m), t.unhex(tickets[2].sigma));
const batch = [
  { name: 'all valid', items },
  { name: "item 1 carries item 2's ticket", items: badItems },
].map(({ name, items }) => {
  const cs = t.transcriptCoefficients(pk, items);
  const parsed = items.map((it) => ({ m: it.subarray(0, it.length - 128), sigma: t.decodeG1(it.subarray(it.length - 128)) }));
  return {
    name,
    items: parsed.map((p) => ({ m: hex(p.m), sigma: hex(t.encodeG1(p.sigma)) })),
    coefficients: cs.map((c) => hex(t.toBytes(c, 16))),
    bad: t.batchVerify(t.decodeG2(pk), parsed, cs),
  };
});

const hash = t.keccak256(enc.encode('a userOpHash made in TypeScript'));
const binding = {
  hash: hex(hash),
  kappa: tickets[0].kappa,
  signature: hex(t.signHash(t.unhex(tickets[0].kappa_secret), hash)),
};

const doc = {
  version: 1,
  description:
    'Tickets made by ts/ticket alone (ts/ticket/scripts/make-vectors.ts), for crates/ to accept. The key is dealt here: a random polynomial of degree t - 1 over the scalar field, shares at index + 1. Inputs are keccak256(seed text || uint64(counter)).',
  seed_text: seedText,
  n,
  t: threshold,
  terms: {
    chain_id: hex(terms.chainId),
    issuer: hex(terms.issuer),
    scheme: terms.scheme,
    pk: hex(terms.pk),
    start: Number(terms.start),
    end: Number(terms.end),
    denomination: hex(terms.denomination),
    fee: hex(terms.fee),
  },
  chi: hex(chi),
  pk: hex(pk),
  shares: shares.map((s) => ({ index: s.index, x: hex(t.toBytes(s.x, 32)), pk: hex(t.encodeG2(t.G2.BASE.multiply(s.x))) })),
  tickets,
  batch,
  binding,
};
writeFileSync(out, JSON.stringify(doc, null, 2) + '\n');
console.log(`wrote ${out}: ${tickets.length} tickets, ${batch.length} batches`);
