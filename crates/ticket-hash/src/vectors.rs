//! `vectors/fors.json`: checks of scheme `0x05` that every implementation
//! plays, written from fixed seeds so that every run writes the same file.

use crate::fors::{Instance, verify};
use crate::{N, Params, SETS, keccak256};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use serde_json::{Value, json};

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn instance(p: Params, seed: &[u8]) -> Instance {
    let pp: [u8; N] = keccak256(&[b"pp".as_slice(), seed].concat())[..N]
        .try_into()
        .unwrap();
    Instance::new(p, pp, keccak256(&[b"seed".as_slice(), seed].concat()))
}

fn case(p: &Params, pk: &[u8], m: &[u8], sigma: &[u8], what: &str) -> Value {
    json!({
        "set": format!("k={} a={} q={}", p.k, p.a, p.q),
        "case": what,
        "pk": hex0x(pk),
        "m": hex0x(m),
        "sigma": hex0x(sigma),
        "valid": verify(pk, m, sigma),
    })
}

/// The vectors: for two small shapes and two of Phase 7's sets, three valid
/// tickets on random messages of 106, 158 and 1 bytes, then a flipped leaf
/// bit, a flipped last sibling bit, and a valid sigma on another message.
pub fn vectors() -> Value {
    let mut out = Vec::new();
    for (i, p) in [Params::new(2, 3, 1), Params::new(4, 5, 2), SETS[0], SETS[1]]
        .into_iter()
        .enumerate()
    {
        let inst = instance(p, &[i as u8; 32]);
        let pk = inst.pk.encode();
        let mut rng = ChaCha20Rng::from_seed([i as u8 + 40; 32]);
        for len in [106, 158, 1] {
            let mut m = vec![0u8; len];
            rng.fill_bytes(&mut m);
            out.push(case(&p, &pk, &m, &inst.sign(&m), "valid"));
        }
        let mut m = vec![7u8; 106];
        m[0] = i as u8;
        let sigma = inst.sign(&m);
        let mut bad = sigma.clone();
        bad[0] ^= 1;
        out.push(case(&p, &pk, &m, &bad, "a leaf bit flipped"));
        let mut bad = sigma.clone();
        let at = sigma.len() - 1;
        bad[at] ^= 0x80;
        out.push(case(&p, &pk, &m, &bad, "the last sibling's bit flipped"));
        let mut other = m.clone();
        other[105] ^= 1;
        out.push(case(
            &p,
            &pk,
            &other,
            &sigma,
            "a valid sigma on another message",
        ));
    }
    json!({
        "version": 1,
        "description": "Scheme 0x05 (docs/spec/10-hash-ticket.md): pk, m and sigma, and whether the check accepts. Written by `cargo run --release -p ticket-hash -- vectors`.",
        "vectors": out,
    })
}

/// The file as written.
pub fn render() -> String {
    serde_json::to_string_pretty(&vectors()).unwrap() + "\n"
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_committed_file_is_what_would_be_written() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/fors.json");
        assert_eq!(
            std::fs::read_to_string(path).unwrap_or_default(),
            super::render()
        );
    }

    #[test]
    fn the_cases_are_as_named() {
        for v in super::vectors()["vectors"].as_array().unwrap() {
            assert_eq!(v["valid"], v["case"] == "valid", "{}", v["case"]);
        }
    }
}
