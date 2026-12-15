// Blind gas tickets in TypeScript, on @noble/curves: an implementation of
// docs/spec/, independent of the Rust one in crates/, that plays the same
// vectors in vectors/.

import { bls12_381 } from '@noble/curves/bls12-381.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { expand_message_xmd, hash_to_field } from '@noble/curves/abstract/hash-to-curve.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export type Bytes = Uint8Array;
type G1Point = ReturnType<typeof bls12_381.G1.hashToCurve>;
type G2Point = InstanceType<typeof bls12_381.G2.Point>;

const G1 = bls12_381.G1.Point;
const G2 = bls12_381.G2.Point;
const Fp = bls12_381.fields.Fp;
const Fp2 = bls12_381.fields.Fp2;
const Fp12 = bls12_381.fields.Fp12;
export const R_ORDER: bigint = bls12_381.fields.Fr.ORDER;
export const P: bigint = Fp.ORDER;
export const SECP256K1_N: bigint = secp256k1.Point.CURVE().n;

// --- bytes ---------------------------------------------------------------

export function hex(b: Bytes): string {
  return '0x' + Buffer.from(b).toString('hex');
}

export function unhex(s: string): Bytes {
  const t = s.startsWith('0x') ? s.slice(2) : s;
  if (t.length % 2 !== 0 || /[^0-9a-f]/i.test(t)) throw new Error('bad hex');
  return new Uint8Array(Buffer.from(t, 'hex'));
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

export function equal(a: Bytes, b: Bytes): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function toBytes(n: bigint, len: number): Bytes {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) throw new Error('integer too large');
  return out;
}

export function toBigInt(b: Bytes): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

export function keccak256(b: Bytes): Bytes {
  return keccak_256(b);
}

function u64(n: bigint): Bytes {
  return toBytes(n, 8);
}

const text = (s: string): Bytes => new TextEncoder().encode(s);

// --- the key identifier and the message ----------------------------------

export const VERSION = 0x01;
export const MODE_KEY = 0x01;
export const MODE_SLOT = 0x02;

export interface KeyTerms {
  chainId: Bytes; // 32
  issuer: Bytes; // 20
  scheme: number;
  pk: Bytes;
  start: bigint;
  end: bigint;
  denomination: Bytes; // 32
  fee: Bytes; // 32
}

export function chiPreimage(t: KeyTerms): Bytes {
  return concat(t.chainId, t.issuer, Uint8Array.of(t.scheme), keccak256(t.pk), u64(t.start), u64(t.end), t.denomination, t.fee);
}

export function chi(t: KeyTerms): Bytes {
  return keccak256(chiPreimage(t));
}

export interface Slot {
  sender: Bytes; // 20
  nonce: Bytes; // 32
}

export interface Message {
  chi: Bytes;
  payer: Bytes;
  kappa: Bytes;
  rho: Bytes;
  slot: Slot | null;
}

export function encodeMessage(m: Message): Bytes {
  const mode = m.slot ? MODE_SLOT : MODE_KEY;
  const head = concat(Uint8Array.of(VERSION), m.chi, m.payer, Uint8Array.of(mode), m.kappa, m.rho);
  return m.slot ? concat(head, m.slot.sender, m.slot.nonce) : head;
}

export class RefusedError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

export function decodeMessage(b: Bytes): Message {
  if (b.length !== 106 && b.length !== 158) throw new RefusedError('length');
  if (b[0] !== VERSION) throw new RefusedError('version');
  const mode = b[53];
  if (mode !== MODE_KEY && mode !== MODE_SLOT) throw new RefusedError('mode');
  if (b.length !== (mode === MODE_KEY ? 106 : 158)) throw new RefusedError('length');
  return {
    chi: b.slice(1, 33),
    payer: b.slice(33, 53),
    kappa: b.slice(54, 74),
    rho: b.slice(74, 106),
    slot: mode === MODE_SLOT ? { sender: b.slice(106, 126), nonce: b.slice(126, 158) } : null,
  };
}

export function encodePay(mode: number, kappa: Bytes, rho: Bytes, sigma: Bytes): Bytes {
  return concat(Uint8Array.of(mode), kappa, rho, sigma);
}

// --- EIP-2537 encodings ----------------------------------------------------

function coordinates(b: Bytes, n: number): bigint[] {
  if (b.length !== 64 * n) throw new RefusedError('length');
  const out: bigint[] = [];
  for (let i = 0; i < n; i++) {
    const c = b.subarray(64 * i, 64 * i + 64);
    if (c.subarray(0, 16).some((x) => x !== 0)) throw new RefusedError('padding');
    const fe = toBigInt(c.subarray(16));
    if (fe >= P) throw new RefusedError('not_in_field');
    out.push(fe);
  }
  if (b.every((x) => x === 0)) throw new RefusedError('infinity');
  return out;
}

const pad = (fe: bigint): Bytes => toBytes(fe, 64);

export function decodeG1(b: Bytes): G1Point {
  const [x, y] = coordinates(b, 2);
  const rhs = Fp.add(Fp.mul(Fp.sqr(x), x), 4n);
  if (!Fp.eql(Fp.sqr(y), rhs)) throw new RefusedError('not_on_curve');
  const p = G1.fromAffine({ x, y });
  if (!p.isTorsionFree()) throw new RefusedError('not_in_subgroup');
  return p;
}

export function encodeG1(p: G1Point): Bytes {
  if (p.is0()) return new Uint8Array(128);
  const { x, y } = p.toAffine();
  return concat(pad(x), pad(y));
}

const B2 = Fp2.create({ c0: 4n, c1: 4n });

export function decodeG2(b: Bytes): G2Point {
  const [x0, x1, y0, y1] = coordinates(b, 4);
  const x = Fp2.create({ c0: x0, c1: x1 });
  const y = Fp2.create({ c0: y0, c1: y1 });
  const rhs = Fp2.add(Fp2.mul(Fp2.sqr(x), x), B2);
  if (!Fp2.eql(Fp2.sqr(y), rhs)) throw new RefusedError('not_on_curve');
  const p = G2.fromAffine({ x, y });
  if (!p.isTorsionFree()) throw new RefusedError('not_in_subgroup');
  return p;
}

export function encodeG2(p: G2Point): Bytes {
  if (p.is0()) return new Uint8Array(256);
  const { x, y } = p.toAffine();
  return concat(pad(x.c0), pad(x.c1), pad(y.c0), pad(y.c1));
}

// --- threshold blind BLS -----------------------------------------------------

export const NAMESPACE = text('ETH_BLIND_GAS_TICKET_V1');
export const DST = text('BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_');
export const BATCH_TAG = text('ETH_BLIND_GAS_BATCH_V1');

function varint(n: number): Bytes {
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    out.push(byte);
  } while (n !== 0);
  return Uint8Array.from(out);
}

/** The bytes hashed to G1: varint(len(namespace)) || namespace || m. */
export function framed(m: Bytes): Bytes {
  return concat(varint(NAMESPACE.length), NAMESPACE, m);
}

export function hashToG1(m: Bytes): G1Point {
  return bls12_381.G1.hashToCurve(framed(m), { DST }) as G1Point;
}

const mod = (a: bigint, n: bigint): bigint => ((a % n) + n) % n;

function invMod(a: bigint, n: bigint): bigint {
  let [r0, r1, s0, s1] = [mod(a, n), n, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('not invertible');
  return mod(s0, n);
}

export function blind(m: Bytes, r: bigint): G1Point {
  if (mod(r, R_ORDER) === 0n) throw new RefusedError('zero_blinding');
  return hashToG1(m).multiply(mod(r, R_ORDER));
}

/** One issuer's answer, S_i = x_i * B. */
export function answer(x: bigint, request: G1Point): G1Point {
  return request.multiply(mod(x, R_ORDER));
}

/** Lagrange interpolation at zero; share index i is evaluated at i + 1. */
export function combine(partials: { index: number; s: G1Point }[]): G1Point {
  const xs = partials.map((p) => BigInt(p.index + 1));
  let acc = G1.ZERO;
  partials.forEach((p, j) => {
    let num = 1n;
    let den = 1n;
    xs.forEach((xk, k) => {
      if (k === j) return;
      num = mod(num * xk, R_ORDER);
      den = mod(den * (xk - xs[j]), R_ORDER);
    });
    acc = acc.add(p.s.multiply(mod(num * invMod(den, R_ORDER), R_ORDER)));
  });
  return acc;
}

export function unblind(response: G1Point, r: bigint): G1Point {
  return response.multiply(invMod(r, R_ORDER));
}

/** e(s, g2) == e(h, pk), as e(s, -g2) * e(h, pk) == 1. Refuses s = 0. */
export function pairingCheck(pk: G2Point, h: G1Point, s: G1Point): boolean {
  if (s.is0()) return false;
  const e = bls12_381.pairingBatch([
    { g1: s, g2: G2.BASE.negate() },
    { g1: h, g2: pk },
  ]);
  return Fp12.eql(e, Fp12.ONE);
}

/** The scheme's verify over bytes: returns null, or the refusal's code. */
export function verify(pk: Bytes, m: Bytes, sigma: Bytes): string | null {
  try {
    const key = decodeG2(pk);
    const s = decodeG1(sigma);
    return pairingCheck(key, hashToG1(m), s) ? null : 'pairing';
  } catch (e) {
    if (e instanceof RefusedError) return e.code;
    throw e;
  }
}

/** The issuer contract's check over bytes: null, or the refusal's code. */
export function checkAnswer(pk: Bytes, request: Bytes, response: Bytes): string | null {
  try {
    const key = decodeG2(pk);
    const b = decodeG1(request);
    const s = decodeG1(response);
    return pairingCheck(key, b, s) ? null : 'pairing';
  } catch (e) {
    if (e instanceof RefusedError) return e.code;
    throw e;
  }
}

export function transcriptCoefficients(pk: Bytes, items: Bytes[]): bigint[] {
  const seed = keccak256(concat(BATCH_TAG, pk, ...items));
  return items.map((_, i) => {
    const c = toBigInt(keccak256(concat(seed, toBytes(BigInt(i), 4))).subarray(0, 16));
    return c === 0n ? 1n : c;
  });
}

function bisect(pk: G2Point, hs: G1Point[], ss: G1Point[], cs: bigint[], offset: number, bad: number[]): void {
  if (hs.length === 0) return;
  if (hs.length === 1) {
    if (!pairingCheck(pk, hs[0], ss[0])) bad.push(offset);
    return;
  }
  let h = G1.ZERO;
  let s = G1.ZERO;
  hs.forEach((_, i) => {
    h = h.add(hs[i].multiply(cs[i]));
    s = s.add(ss[i].multiply(cs[i]));
  });
  if (pairingCheck(pk, h, s)) return;
  const mid = Math.floor(hs.length / 2);
  bisect(pk, hs.slice(0, mid), ss.slice(0, mid), cs.slice(0, mid), offset, bad);
  bisect(pk, hs.slice(mid), ss.slice(mid), cs.slice(mid), offset + mid, bad);
}

/** Verifies many tickets under one key; returns the failing indices. */
export function batchVerify(pk: G2Point, tickets: { m: Bytes; sigma: G1Point }[], cs: bigint[]): number[] {
  const bad: number[] = [];
  bisect(pk, tickets.map((t) => hashToG1(t.m)), tickets.map((t) => t.sigma), cs, 0, bad);
  return bad;
}

// --- the one-time key ---------------------------------------------------------

export function address(uncompressed: Bytes): Bytes {
  return keccak256(uncompressed.subarray(1)).subarray(12);
}

export function kappaAddress(secret: Bytes): Bytes {
  return address(secp256k1.getPublicKey(secret, false));
}

/** Signs a 32-byte hash: r || s || v, low s, v in {27, 28}. */
export function signHash(secret: Bytes, hash: Bytes): Bytes {
  const raw = secp256k1.sign(hash, secret, { prehash: false, format: 'recovered', lowS: true });
  const sig = secp256k1.Signature.fromBytes(raw, 'recovered');
  return concat(toBytes(sig.r, 32), toBytes(sig.s, 32), Uint8Array.of(27 + (sig.recovery ?? 0)));
}

/** Recovers the signer under ECDSA.recover's rules: null and the address, or the refusal's code. */
export function recover(hash: Bytes, signature: Bytes): { error: string | null; address?: Bytes } {
  if (signature.length !== 65) return { error: 'length' };
  const v = signature[64];
  if (v !== 27 && v !== 28) return { error: 'bad_v' };
  const r = toBigInt(signature.subarray(0, 32));
  const s = toBigInt(signature.subarray(32, 64));
  if (r === 0n || s === 0n || r >= SECP256K1_N || s >= SECP256K1_N) return { error: 'bad_scalar' };
  if (s > SECP256K1_N / 2n) return { error: 'high_s' };
  try {
    const point = new secp256k1.Signature(r, s).addRecoveryBit(v - 27).recoverPublicKey(hash);
    return { error: null, address: address(point.toBytes(false)) };
  } catch {
    return { error: 'recover' };
  }
}

export function checkBinding(kappa: Bytes, hash: Bytes, signature: Bytes): string | null {
  const r = recover(hash, signature);
  if (r.error) return r.error;
  return equal(r.address!, kappa) ? null : 'wrong_signer';
}

// --- EntryPoint v0.9.0 userOpHash ---------------------------------------------

export const PAYMASTER_SIG_MAGIC = unhex('0x22e325a297439656');

export interface PackedUserOperation {
  sender: Bytes;
  nonce: Bytes;
  initCode: Bytes;
  callData: Bytes;
  accountGasLimits: Bytes;
  preVerificationGas: Bytes;
  gasFees: Bytes;
  paymasterAndData: Bytes;
  signature: Bytes;
}

export function paymasterSignatureLength(pmd: Bytes): number {
  const n = pmd.length;
  if (n < 52 + 10) return 0;
  if (!equal(pmd.subarray(n - 8), PAYMASTER_SIG_MAGIC)) return 0;
  const len = (pmd[n - 10] << 8) | pmd[n - 9];
  if (len > n - 62) throw new RefusedError('paymaster_signature_length');
  return len;
}

export function appendPaymasterSignature(signed: Bytes, sig: Bytes): Bytes {
  return concat(signed, sig, Uint8Array.of(sig.length >> 8, sig.length & 0xff), PAYMASTER_SIG_MAGIC);
}

export function paymasterDataKeccak(pmd: Bytes): Bytes {
  const len = paymasterSignatureLength(pmd);
  if (len === 0) return keccak256(pmd);
  return keccak256(concat(pmd.subarray(0, pmd.length - (len + 10)), PAYMASTER_SIG_MAGIC));
}

export function isEip7702InitCode(initCode: Bytes): boolean {
  if (initCode.length < 2) return false;
  const start = new Uint8Array(20);
  start.set(initCode.subarray(0, 20));
  return start[0] === 0x77 && start[1] === 0x02 && start.subarray(2).every((x) => x === 0);
}

const word = (a: Bytes): Bytes => concat(new Uint8Array(32 - a.length), a);

export function domainSeparator(chainId: Bytes, entryPoint: Bytes): Bytes {
  return keccak256(
    concat(
      keccak256(text('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')),
      keccak256(text('ERC4337')),
      keccak256(text('1')),
      chainId,
      word(entryPoint),
    ),
  );
}

export function structHash(op: PackedUserOperation, delegate: Bytes | null): Bytes {
  let initCodeHash: Bytes;
  if (isEip7702InitCode(op.initCode)) {
    if (!delegate) throw new RefusedError('missing_delegate');
    initCodeHash = keccak256(op.initCode.length > 20 ? concat(delegate, op.initCode.subarray(20)) : delegate);
  } else {
    initCodeHash = keccak256(op.initCode);
  }
  return keccak256(
    concat(
      keccak256(text('PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)')),
      word(op.sender),
      op.nonce,
      initCodeHash,
      keccak256(op.callData),
      op.accountGasLimits,
      op.preVerificationGas,
      op.gasFees,
      paymasterDataKeccak(op.paymasterAndData),
    ),
  );
}

export function userOpHash(op: PackedUserOperation, entryPoint: Bytes, chainId: Bytes, delegate: Bytes | null): Bytes {
  return keccak256(concat(Uint8Array.of(0x19, 0x01), domainSeparator(chainId, entryPoint), structHash(op, delegate)));
}

// --- the wallet's derivation -----------------------------------------------------

export const DST_KAPPA = text('ETH_BLIND_GAS_WALLET_V1_KAPPA');
export const DST_BLIND = text('ETH_BLIND_GAS_WALLET_V1_BLIND');
export const DST_SALT = text('ETH_BLIND_GAS_WALLET_V1_SALT');

export interface Path {
  chi: Bytes;
  payer: Bytes;
  mode: number;
  index: bigint;
}

export function pathBytes(seed: Bytes, p: Path): Bytes {
  return concat(seed, p.chi, p.payer, Uint8Array.of(p.mode), u64(p.index));
}

function toField(msg: Bytes, dst: Bytes, p: bigint): bigint {
  return hash_to_field(msg, 1, { DST: dst, p, m: 1, k: 128, expand: 'xmd', hash: sha256 })[0][0];
}

export interface Secrets {
  kappaSecret: Bytes;
  kappa: Bytes;
  r: bigint;
  rho: Bytes;
}

export function derive(seed: Bytes, p: Path): Secrets {
  if (p.mode !== MODE_KEY && p.mode !== MODE_SLOT) throw new RefusedError('mode');
  const msg = pathBytes(seed, p);
  const k = toField(msg, DST_KAPPA, SECP256K1_N);
  const r = toField(msg, DST_BLIND, R_ORDER);
  if (k === 0n || r === 0n) throw new RefusedError('zero_secret');
  const kappaSecret = toBytes(k, 32);
  return { kappaSecret, kappa: kappaAddress(kappaSecret), r, rho: expand_message_xmd(msg, DST_SALT, 32, sha256) };
}

export { G1, G2 };
export type { G1Point, G2Point };
