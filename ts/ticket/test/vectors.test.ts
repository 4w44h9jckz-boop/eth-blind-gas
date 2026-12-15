// Plays every vector file the Rust implementation wrote: each value is
// rebuilt here from its inputs and compared byte for byte, each valid case is
// accepted, and each refusal case is refused with the same code.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as t from '../src/index.ts';

const dir = fileURLToPath(new URL('../../../vectors/', import.meta.url));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const load = (name: string): any => JSON.parse(readFileSync(dir + name, 'utf8'));
const b = t.unhex;
const same = (got: Uint8Array, want: string, what: string): void => assert.equal(t.hex(got), want, what);

function code(f: () => unknown): string | null {
  try {
    f();
    return null;
  } catch (e) {
    if (e instanceof t.RefusedError) return e.code;
    throw e;
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function terms(j: any): t.KeyTerms {
  return {
    chainId: b(j.chain_id),
    issuer: b(j.issuer),
    scheme: j.scheme,
    pk: b(j.pk),
    start: BigInt(j.start),
    end: BigInt(j.end),
    denomination: b(j.denomination),
    fee: b(j.fee),
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const slot = (j: any): t.Slot | null => (j ? { sender: b(j.sender), nonce: b(j.nonce) } : null);

test('hash_to_g1: framing and H(m)', () => {
  const v = load('hash_to_g1.json');
  same(t.NAMESPACE, v.namespace, 'namespace');
  same(t.DST, v.dst, 'dst');
  assert.ok(v.cases.length > 0);
  for (const c of v.cases) {
    same(t.framed(b(c.m)), c.framed, c.name);
    same(t.encodeG1(t.hashToG1(b(c.m))), c.h, c.name);
  }
});

test('points: EIP-2537 decoding and its refusals', () => {
  const v = load('points.json');
  for (const [cases, decode, encode] of [
    [v.g1, t.decodeG1, t.encodeG1],
    [v.g2, t.decodeG2, t.encodeG2],
  ] as const) {
    assert.ok(cases.length > 0);
    for (const c of cases) {
      const bytes = b(c.bytes);
      assert.equal(code(() => decode(bytes)), c.error, c.name);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      if (c.error === null) same((encode as any)((decode as any)(bytes)), c.bytes, c.name);
    }
  }
});

test('messages: chi, m and the refusals', () => {
  const v = load('messages.json');
  for (const c of v.cases) {
    const k = terms(c.terms);
    same(t.chiPreimage(k), c.chi_preimage, c.name);
    same(t.chi(k), c.chi, c.name);
    const m = { chi: b(c.chi), payer: b(c.payer), kappa: b(c.kappa), rho: b(c.rho), slot: slot(c.slot) };
    same(t.encodeMessage(m), c.m, c.name);
    same(t.encodeMessage(t.decodeMessage(b(c.m))), c.m, c.name);
  }
  assert.ok(v.refuse.length > 0);
  for (const c of v.refuse) assert.equal(code(() => t.decodeMessage(b(c.m))), c.error, c.name);
});

test('tickets: the key, derivation, blind, answer, combine, unblind, verify', () => {
  const v = load('tickets.json');
  same(t.DST_KAPPA, v.wallet.dst_kappa, 'dst_kappa');
  same(t.DST_BLIND, v.wallet.dst_blind, 'dst_blind');
  same(t.DST_SALT, v.wallet.dst_salt, 'dst_salt');
  const key = v.key;
  const pk = t.decodeG2(b(key.pk));
  same(t.chi(terms(key.terms)), key.chi, 'chi');
  assert.equal(key.terms.pk, key.pk);
  const xs = new Map<number, bigint>();
  for (const s of key.shares) {
    const x = t.toBigInt(b(s.x));
    xs.set(s.index, x);
    same(t.encodeG2(t.G2.BASE.multiply(x)), s.pk, `share ${s.index} key`);
  }
  // Any quorum of share keys interpolates to the group key.
  for (let skip = 0; skip < key.n; skip++) {
    const quorum = key.shares.filter((s: { index: number }) => s.index !== skip).slice(0, key.t);
    let acc = t.G2.ZERO;
    const ids = quorum.map((s: { index: number }) => BigInt(s.index + 1));
    quorum.forEach((s: { index: number; pk: string }, j: number) => {
      let num = 1n;
      let den = 1n;
      ids.forEach((id: bigint, k: number) => {
        if (k === j) return;
        num = (num * id) % t.R_ORDER;
        den = (((den * (id - ids[j])) % t.R_ORDER) + t.R_ORDER) % t.R_ORDER;
      });
      const lambda = (num * modPow(den, t.R_ORDER - 2n, t.R_ORDER)) % t.R_ORDER;
      acc = acc.add(t.decodeG2(b(s.pk)).multiply(lambda));
    });
    assert.ok(acc.equals(pk), `quorum without ${skip}`);
  }

  assert.ok(v.cases.length > 0);
  for (const c of v.cases) {
    const path = { chi: b(c.path.chi), payer: b(c.path.payer), mode: c.path.mode, index: BigInt(c.path.index) };
    const s = t.derive(b(c.seed), path);
    same(s.kappaSecret, c.kappa_secret, c.name);
    same(s.kappa, c.kappa, c.name);
    same(t.toBytes(s.r, 32), c.r, c.name);
    same(s.rho, c.rho, c.name);
    const m = t.encodeMessage({ chi: path.chi, payer: path.payer, kappa: s.kappa, rho: s.rho, slot: slot(c.slot) });
    same(m, c.m, c.name);
    same(t.encodeG1(t.hashToG1(m)), c.h, c.name);
    const request = t.blind(m, s.r);
    same(t.encodeG1(request), c.request, c.name);
    assert.deepEqual(c.partials.map((p: { index: number }) => p.index), c.quorum);
    const partials = c.partials.map((p: { index: number; s: string }) => {
      const sp = t.answer(xs.get(p.index)!, request);
      same(t.encodeG1(sp), p.s, `${c.name}: partial ${p.index}`);
      return { index: p.index, s: sp };
    });
    const response = t.combine(partials);
    same(t.encodeG1(response), c.response, c.name);
    assert.equal(t.checkAnswer(b(key.pk), b(c.request), b(c.response)), null, c.name);
    const sigma = t.unblind(response, s.r);
    same(t.encodeG1(sigma), c.sigma, c.name);
    assert.equal(t.verify(b(key.pk), m, b(c.sigma)), null, c.name);
    same(t.encodePay(path.mode, s.kappa, s.rho, t.encodeG1(sigma)), c.pay, c.name);
  }

  for (const c of v.answers) assert.equal(t.checkAnswer(b(c.pk), b(c.request), b(c.response)), c.error, c.name);
  const sharePk = new Map<number, string>(key.shares.map((s: { index: number; pk: string }) => [s.index, s.pk]));
  for (const c of v.partials) {
    const valid = t.pairingCheck(t.decodeG2(b(sharePk.get(c.index)!)), t.decodeG1(b(c.request)), t.decodeG1(b(c.partial)));
    assert.equal(valid, c.valid, c.name);
  }
  assert.ok(v.verify_refuse.length > 0);
  for (const c of v.verify_refuse) assert.equal(t.verify(b(c.pk), b(c.m), b(c.sigma)), c.error, c.name);
});

function modPow(base: bigint, e: bigint, n: bigint): bigint {
  let r = 1n;
  base %= n;
  while (e > 0n) {
    if (e & 1n) r = (r * base) % n;
    base = (base * base) % n;
    e >>= 1n;
  }
  return r;
}

test('batch: transcript coefficients and bisection', () => {
  const v = load('batch.json');
  same(t.BATCH_TAG, v.tag, 'tag');
  const pk = t.decodeG2(b(v.pk));
  assert.ok(v.sets.length > 0);
  for (const set of v.sets) {
    const items = set.items.map((i: { m: string; sigma: string }) => ({ m: b(i.m), sigma: t.decodeG1(b(i.sigma)) }));
    const cs = t.transcriptCoefficients(
      b(v.pk),
      set.items.map((i: { m: string; sigma: string }) => t.concat(b(i.m), b(i.sigma))),
    );
    assert.deepEqual(cs.map((c) => t.hex(t.toBytes(c, 16))), set.coefficients, set.name);
    assert.deepEqual(t.batchVerify(pk, items, cs), set.bad, set.name);
  }
});

test('userop: v0.9.0 userOpHash, the paymaster signature suffix and the binding', () => {
  const v = load('userop.json');
  same(t.PAYMASTER_SIG_MAGIC, v.magic, 'magic');
  const entryPoint = b(v.entry_point);
  const chainId = b(v.chain_id);
  assert.ok(v.cases.length > 0);
  for (const c of v.cases) {
    const op: t.PackedUserOperation = {
      sender: b(c.op.sender),
      nonce: b(c.op.nonce),
      initCode: b(c.op.init_code),
      callData: b(c.op.call_data),
      accountGasLimits: b(c.op.account_gas_limits),
      preVerificationGas: b(c.op.pre_verification_gas),
      gasFees: b(c.op.gas_fees),
      paymasterAndData: b(c.op.paymaster_and_data),
      signature: b(c.op.signature),
    };
    const delegate = c.delegate ? b(c.delegate) : null;
    assert.equal(t.isEip7702InitCode(op.initCode), delegate !== null, c.name);
    same(t.appendPaymasterSignature(b(c.signed_paymaster_data), b(c.binding)), c.op.paymaster_and_data, c.name);
    same(t.paymasterDataKeccak(op.paymasterAndData), c.paymaster_data_keccak, c.name);
    same(t.domainSeparator(chainId, entryPoint), c.domain_separator, c.name);
    same(t.structHash(op, delegate), c.struct_hash, c.name);
    const hash = t.userOpHash(op, entryPoint, chainId, delegate);
    same(hash, c.user_op_hash, c.name);
    // The hash is the same whatever paymaster signature the suffix carries.
    const placeholder = { ...op, paymasterAndData: t.appendPaymasterSignature(b(c.signed_paymaster_data), new Uint8Array(65)) };
    same(t.userOpHash(placeholder, entryPoint, chainId, delegate), c.user_op_hash, c.name);
    same(t.kappaAddress(b(c.kappa_secret)), c.kappa, c.name);
    same(t.signHash(b(c.kappa_secret), hash), c.binding, c.name);
    assert.equal(t.checkBinding(b(c.kappa), hash, b(c.binding)), null, c.name);
  }
  assert.ok(v.refuse.length > 0);
  for (const c of v.refuse) assert.equal(t.checkBinding(b(c.kappa), b(c.hash), b(c.signature)), c.error, c.name);
});

test('the TS-made vectors verify here too', () => {
  const v = load('ts-made.json');
  assert.ok(v.tickets.length > 0);
  for (const c of v.tickets) assert.equal(t.verify(b(v.pk), b(c.m), b(c.sigma)), null, c.name);
});
