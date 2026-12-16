//! Random 1-out-of-2 oblivious transfer from ML-KEM-768, in the construction
//! of Masny and Rindal, "Endemic Oblivious Transfer" (ACM CCS 2019, ePrint
//! 2019/706), as libOTe's `MR-Kyber` instantiates it with Kyber. Written here
//! from the paper's description. Not audited: for the experiment only.
//!
//! The receiver, with choice $c$, makes a real key pair and sends two strings
//! $r_0, r_1$ in the group of encapsulation keys (the vector $\hat t$ of
//! FIPS 203, coefficient-wise modulo 3329, with one shared seed $\rho$):
//! $r_{1-c}$ uniform, and $r_c = \hat t - H(c, r_{1-c})$. The sender sets
//! $\mathrm{pk}_b = r_b + H(b, r_{1-b})$ for both $b$, encapsulates to each,
//! and keeps both shared keys; the receiver decapsulates the one it can. The
//! receiver knows a secret key for $\mathrm{pk}_c$ only, and the sender sees
//! two strings that look uniform either way.
//!
//! The outputs are 16-byte keys: `keccak256(tag || sid || b || K_b || ct_b)`.

use crate::keccak256;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use rand_core::{CryptoRng, Rng};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

const Q: u16 = 3329;
/// Coefficients of $\hat t$: three polynomials of 256.
const COEFFS: usize = 3 * 256;
/// Bytes of $\hat t$ encoded, 12 bits a coefficient.
pub const T_BYTES: usize = COEFFS * 3 / 2;
/// Bytes of an encapsulation key: $\hat t$ and $\rho$.
pub const EK_BYTES: usize = T_BYTES + 32;
/// Bytes of a ciphertext.
pub const CT_BYTES: usize = 1088;
/// What the receiver sends for one transfer: $\rho$, $r_0$, $r_1$.
pub const RECEIVER_BYTES: usize = 32 + 2 * T_BYTES;
/// What the sender sends for one transfer: two ciphertexts.
pub const SENDER_BYTES: usize = 2 * CT_BYTES;

const TAG_H: &[u8] = b"ETH_BLIND_GAS_OT_H";
const TAG_K: &[u8] = b"ETH_BLIND_GAS_OT_K";

type T = [u16; COEFFS];

fn decode(b: &[u8]) -> T {
    let mut t = [0u16; COEFFS];
    for i in 0..COEFFS / 2 {
        let (x, y, z) = (b[3 * i] as u16, b[3 * i + 1] as u16, b[3 * i + 2] as u16);
        t[2 * i] = x | ((y & 0x0f) << 8);
        t[2 * i + 1] = (y >> 4) | (z << 4);
    }
    t
}

fn encode(t: &T) -> Vec<u8> {
    let mut b = Vec::with_capacity(T_BYTES);
    for i in 0..COEFFS / 2 {
        let (x, y) = (t[2 * i], t[2 * i + 1]);
        b.push(x as u8);
        b.push(((x >> 8) as u8) | ((y as u8) << 4));
        b.push((y >> 4) as u8);
    }
    b
}

fn add(x: &T, y: &T) -> T {
    let mut z = [0u16; COEFFS];
    for i in 0..COEFFS {
        z[i] = (x[i] + y[i]) % Q;
    }
    z
}

fn sub(x: &T, y: &T) -> T {
    let mut z = [0u16; COEFFS];
    for i in 0..COEFFS {
        z[i] = (x[i] + Q - y[i]) % Q;
    }
    z
}

/// Uniform coefficients by rejection from a SHAKE256 stream.
fn sample(mut r: impl XofReader) -> T {
    let mut t = [0u16; COEFFS];
    let mut n = 0;
    let mut buf = [0u8; 3];
    while n < COEFFS {
        r.read(&mut buf);
        for v in [
            (buf[0] as u16) | ((buf[1] as u16 & 0x0f) << 8),
            (buf[1] as u16 >> 4) | ((buf[2] as u16) << 4),
        ] {
            if v < Q && n < COEFFS {
                t[n] = v;
                n += 1;
            }
        }
    }
    t
}

/// $H(b, r)$: the hash into the group, bound to the transfer's identifier.
fn hash_to_group(sid: &[u8], b: u8, rho: &[u8], r: &T) -> T {
    let mut x = Shake256::default();
    x.update(TAG_H);
    x.update(&(sid.len() as u32).to_be_bytes());
    x.update(sid);
    x.update(&[b]);
    x.update(rho);
    x.update(&encode(r));
    sample(x.finalize_xof())
}

fn uniform(rng: &mut impl Rng) -> T {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let mut x = Shake256::default();
    x.update(&seed);
    sample(x.finalize_xof())
}

fn output(sid: &[u8], b: u8, k: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(TAG_K.len() + sid.len() + 1 + k.len() + ct.len() + 4);
    buf.extend_from_slice(TAG_K);
    buf.extend_from_slice(&(sid.len() as u32).to_be_bytes());
    buf.extend_from_slice(sid);
    buf.push(b);
    buf.extend_from_slice(k);
    buf.extend_from_slice(ct);
    keccak256(&buf)[..16].try_into().unwrap()
}

/// The receiver's state for one transfer.
pub struct Receiver {
    choice: u8,
    dk: DecapsulationKey<MlKem768>,
    sid: Vec<u8>,
}

/// The receiver's first and only message: $\rho \Vert r_0 \Vert r_1$.
pub fn receive(sid: &[u8], choice: u8, rng: &mut impl CryptoRng) -> (Receiver, Vec<u8>) {
    let mut seed = Seed::default();
    rng.fill_bytes(&mut seed);
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ek = dk.encapsulation_key().to_bytes();
    let (t_hat, rho) = (decode(&ek[..T_BYTES]), &ek[T_BYTES..]);
    let other = uniform(rng);
    let mine = sub(&t_hat, &hash_to_group(sid, choice, rho, &other));
    let (r0, r1) = if choice == 0 {
        (mine, other)
    } else {
        (other, mine)
    };
    let mut msg = Vec::with_capacity(RECEIVER_BYTES);
    msg.extend_from_slice(rho);
    msg.extend_from_slice(&encode(&r0));
    msg.extend_from_slice(&encode(&r1));
    (
        Receiver {
            choice,
            dk,
            sid: sid.to_vec(),
        },
        msg,
    )
}

/// The sender's answer, and its two output keys. `None` if the message is
/// malformed.
pub fn send(sid: &[u8], msg: &[u8], rng: &mut impl CryptoRng) -> Option<(Vec<u8>, [[u8; 16]; 2])> {
    if msg.len() != RECEIVER_BYTES {
        return None;
    }
    let rho = &msg[..32];
    let r = [decode(&msg[32..32 + T_BYTES]), decode(&msg[32 + T_BYTES..])];
    if r.iter().any(|t| t.iter().any(|&v| v >= Q)) {
        return None;
    }
    let mut out = Vec::with_capacity(SENDER_BYTES);
    let mut keys = [[0u8; 16]; 2];
    for b in 0..2u8 {
        let pk = add(
            &r[b as usize],
            &hash_to_group(sid, b, rho, &r[1 - b as usize]),
        );
        let mut ek_bytes = encode(&pk);
        ek_bytes.extend_from_slice(rho);
        let ek = EncapsulationKey::<MlKem768>::new_from_slice(&ek_bytes).ok()?;
        let (ct, k) = ek.encapsulate_with_rng(rng);
        keys[b as usize] = output(sid, b, &k, &ct);
        out.extend_from_slice(&ct);
    }
    Some((out, keys))
}

impl Receiver {
    /// The key for the receiver's choice.
    pub fn finish(&self, answer: &[u8]) -> Option<[u8; 16]> {
        if answer.len() != SENDER_BYTES {
            return None;
        }
        let ct = &answer[self.choice as usize * CT_BYTES..(self.choice as usize + 1) * CT_BYTES];
        let ct_arr = ct.try_into().ok()?;
        let k = self.dk.decapsulate(&ct_arr);
        Some(output(&self.sid, self.choice, &k, ct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn the_receiver_gets_its_choice_only() {
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        for i in 0..20u32 {
            let c = (i % 2) as u8;
            let sid = i.to_be_bytes();
            let (r, msg) = receive(&sid, c, &mut rng);
            assert_eq!(msg.len(), RECEIVER_BYTES);
            let (ans, keys) = send(&sid, &msg, &mut rng).unwrap();
            assert_eq!(ans.len(), SENDER_BYTES);
            let k = r.finish(&ans).unwrap();
            assert_eq!(k, keys[c as usize]);
            assert_ne!(k, keys[1 - c as usize]);
        }
    }

    #[test]
    fn encoding_round_trips() {
        let mut rng = ChaCha20Rng::from_seed([2; 32]);
        let t = uniform(&mut rng);
        assert_eq!(decode(&encode(&t)), t);
    }
}
