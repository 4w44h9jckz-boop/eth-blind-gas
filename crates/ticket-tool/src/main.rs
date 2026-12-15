//! A wallet and an issuer committee on the command line, for Foundry's FFI
//! and for scripts. Every command prints one ABI-encoded tuple as `0x` hex,
//! which `vm.ffi` returns as bytes and `abi.decode` reads.
//!
//! The committee is the key generation of `ticket_issuer::dkg::run` for
//! (n, round, seed), recomputed by each call: it is deterministic, so no
//! share is ever written to disk.
//!
//! ```text
//! ticket-tool keygen N ROUND SEED
//!     -> (bytes pk, uint256 quorum)
//! ticket-tool request WALLET_SEED CHI PAYER MODE INDEX SENDER NONCE
//!     -> (bytes32 kappaSecret, address kappa, bytes32 rho, bytes request, bytes m)
//! ticket-tool answer N ROUND SEED QUORUM REQUEST
//!     -> (bytes response)
//! ticket-tool partial N ROUND SEED INDEX REQUEST
//!     -> (bytes partial, bytes sharePk)
//! ticket-tool finish N ROUND SEED WALLET_SEED CHI PAYER MODE INDEX SENDER NONCE RESPONSE
//!     -> (bytes sigma, bytes pay)
//! ticket-tool bind KAPPA_SECRET HASH
//!     -> (bytes signature)
//! ```
//!
//! QUORUM is a comma-separated list of share indices, counted from 0. In key
//! mode SENDER and NONCE are `0x`.

mod frames;

use std::{env, process::exit};
use ticket_core::{
    G1, binding, bls,
    encoding::{decode_g1, encode_g1, encode_g2},
    message::Slot,
};
use ticket_issuer::dkg;
use ticket_wallet::{Path, finish, request};

/// One ABI value: a static 32-byte word, or dynamic bytes.
enum Abi {
    Word([u8; 32]),
    Bytes(Vec<u8>),
}

fn word_from(b: &[u8]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(b);
    w
}

fn uint(v: u64) -> Abi {
    Abi::Word(word_from(&v.to_be_bytes()))
}

/// `abi.encode` of a tuple of words and bytes.
fn encode(values: &[Abi]) -> Vec<u8> {
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let head_len = 32 * values.len();
    for v in values {
        match v {
            Abi::Word(w) => head.extend_from_slice(w),
            Abi::Bytes(b) => {
                head.extend_from_slice(&word_from(&((head_len + tail.len()) as u64).to_be_bytes()));
                tail.extend_from_slice(&word_from(&(b.len() as u64).to_be_bytes()));
                tail.extend_from_slice(b);
                tail.resize(tail.len().div_ceil(32) * 32, 0);
            }
        }
    }
    head.extend_from_slice(&tail);
    head
}

fn fail(msg: &str) -> ! {
    eprintln!("ticket-tool: {msg}");
    exit(1)
}

fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .unwrap_or_else(|_| fail(&format!("not hex: {s}")))
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    bytes(s)
        .try_into()
        .unwrap_or_else(|_| fail(&format!("not {N} bytes: {s}")))
}

fn num<T: std::str::FromStr>(s: &str) -> T {
    s.parse()
        .unwrap_or_else(|_| fail(&format!("not a number: {s}")))
}

fn committee(
    n: &str,
    round: &str,
    seed: &str,
) -> (
    ticket_core::Sharing<ticket_core::MinSig>,
    Vec<ticket_core::Share>,
) {
    dkg::run(num(n), num(round), num(seed))
        .unwrap_or_else(|e| fail(&format!("key generation: {e:?}")))
}

fn path_and_slot(args: &[String]) -> (Path, Option<Slot>) {
    let path = Path {
        chi: arr(&args[0]),
        payer: arr(&args[1]),
        mode: num(&args[2]),
        index: num(&args[3]),
    };
    let sender = bytes(&args[4]);
    let slot = if sender.is_empty() {
        None
    } else {
        Some(Slot {
            sender: sender.try_into().unwrap_or_else(|_| fail("sender")),
            nonce: arr(&args[5]),
        })
    };
    (path, slot)
}

fn g1(s: &str) -> G1 {
    decode_g1(&bytes(s)).unwrap_or_else(|e| fail(&format!("G1: {}", e.code())))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let need = |k: usize| {
        if args.len() != k {
            fail(&format!("{} takes {} arguments", args[0], k - 1))
        }
    };
    let out = match args.first().map(String::as_str) {
        Some("keygen") => {
            need(4);
            let (sharing, _) = committee(&args[1], &args[2], &args[3]);
            encode(&[
                Abi::Bytes(encode_g2(sharing.public()).to_vec()),
                uint(sharing.required() as u64),
            ])
        }
        Some("request") => {
            need(8);
            let (path, slot) = path_and_slot(&args[2..8]);
            let req = request(&arr(&args[1]), path, slot)
                .unwrap_or_else(|e| fail(&format!("request: {e:?}")));
            encode(&[
                Abi::Word(req.secrets.kappa_secret),
                Abi::Word(word_from(&req.secrets.kappa)),
                Abi::Word(req.secrets.rho),
                Abi::Bytes(encode_g1(&req.request).to_vec()),
                Abi::Bytes(req.message.encode()),
            ])
        }
        Some("answer") => {
            need(6);
            let (sharing, shares) = committee(&args[1], &args[2], &args[3]);
            let b = g1(&args[5]);
            let partials: Vec<_> = args[4]
                .split(',')
                .map(|i| bls::answer(&shares[num::<usize>(i)], &b))
                .collect();
            let s = bls::combine(&sharing, &partials)
                .unwrap_or_else(|e| fail(&format!("combine: {e:?}")));
            encode(&[Abi::Bytes(encode_g1(&s).to_vec())])
        }
        Some("partial") => {
            need(6);
            let (sharing, shares) = committee(&args[1], &args[2], &args[3]);
            let share = &shares[num::<usize>(&args[4])];
            let p = bls::answer(share, &g1(&args[5]));
            let public = sharing
                .partial_public(share.index)
                .unwrap_or_else(|_| fail("share"));
            encode(&[
                Abi::Bytes(encode_g1(&p.value).to_vec()),
                Abi::Bytes(encode_g2(&public).to_vec()),
            ])
        }
        Some("finish") => {
            need(12);
            let (sharing, _) = committee(&args[1], &args[2], &args[3]);
            let (path, slot) = path_and_slot(&args[5..11]);
            let req = request(&arr(&args[4]), path, slot)
                .unwrap_or_else(|e| fail(&format!("request: {e:?}")));
            let ticket = finish(sharing.public(), req, &g1(&args[11]))
                .unwrap_or_else(|e| fail(&format!("finish: {e:?}")));
            encode(&[
                Abi::Bytes(encode_g1(&ticket.sigma).to_vec()),
                Abi::Bytes(ticket.pay().encode()),
            ])
        }
        Some("bind") => {
            need(3);
            let sig = binding::sign_hash(&arr(&args[1]), &arr(&args[2]))
                .unwrap_or_else(|e| fail(&format!("bind: {e:?}")));
            encode(&[Abi::Bytes(sig.to_vec())])
        }
        Some("frames-tx") => {
            need(2);
            println!("{}", frames::frames_tx(&args[1]));
            return;
        }
        _ => fail("commands: keygen, request, answer, partial, finish, bind, frames-tx"),
    };
    println!("0x{}", hex::encode(out));
}
