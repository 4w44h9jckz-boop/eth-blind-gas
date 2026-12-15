//! Builds the JSON vectors in `vectors/`, deterministically, from fixed seeds.
//!
//! Every byte string is lowercase hex with a `0x` prefix. Every vector file
//! has a `version` and a `description`. `vectors/README.md` describes each
//! file. The Rust and TypeScript implementations both play every file, and
//! the TypeScript one rebuilds each from its inputs.

use commonware_codec::Encode;
use commonware_math::algebra::{Additive, CryptoGroup, Random};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{Value, json};
use ticket_core::{
    G1, G2, MinSig, PartialSignature, Scalar, Share, Sharing, binding, bls,
    encoding::{P_BE, decode_g1, decode_g2, encode_g1, encode_g2},
    keccak256,
    message::{KeyTerms, MODE_KEY, MODE_SLOT, Message, Slot},
    scheme::Scheme,
    userop::{self, PackedUserOperation},
};
use ticket_issuer::dkg;
use ticket_wallet::{Path, Ticket, finish, request};

pub mod admission;

pub const VERSION: u64 = 1;

pub fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn scalar_hex(s: &Scalar) -> String {
    h(s.encode().as_ref())
}

pub(crate) fn word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn bytes_from(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let mut input = vec![seed];
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&keccak256(&input));
        counter += 1;
    }
    out.truncate(len);
    out
}

pub(crate) fn arr<const N: usize>(seed: u8) -> [u8; N] {
    bytes_from(seed, N).try_into().unwrap()
}

/// The key every ticket vector is issued under: a key generation among four
/// issuers, quorum three.
pub struct VectorKey {
    pub sharing: Sharing<MinSig>,
    pub shares: Vec<Share>,
    pub terms: KeyTerms,
}

pub fn vector_key() -> VectorKey {
    let (sharing, shares) = dkg::run(4, 0, 0x7e57).expect("key generation");
    let terms = KeyTerms {
        chain_id: word(11_155_111),
        issuer: arr(0x11),
        scheme: bls::BlindBls::ID,
        pk: encode_g2(sharing.public()).to_vec(),
        start: 1_767_225_600,
        end: 1_769_904_000,
        denomination: word(2_000_000_000_000_000),
        fee: word(20_000_000_000_000),
    };
    VectorKey {
        sharing,
        shares,
        terms,
    }
}

fn terms_json(t: &KeyTerms) -> Value {
    json!({
        "chain_id": h(&t.chain_id),
        "issuer": h(&t.issuer),
        "scheme": t.scheme,
        "pk": h(&t.pk),
        "start": t.start,
        "end": t.end,
        "denomination": h(&t.denomination),
        "fee": h(&t.fee),
    })
}

fn slot_json(s: &Option<Slot>) -> Value {
    match s {
        None => Value::Null,
        Some(s) => json!({ "sender": h(&s.sender), "nonce": h(&s.nonce) }),
    }
}

/// `messages.json`: $\chi$ from key terms, and $m$ in both modes.
pub fn messages() -> Value {
    let key = vector_key();
    let mut cases = Vec::new();
    let mut other = key.terms.clone();
    other.end += 1;
    for (name, terms) in [
        ("vector key", &key.terms),
        ("vector key, end plus one", &other),
    ] {
        let chi = terms.chi();
        for slot in [
            None,
            Some(Slot {
                sender: arr(0x21),
                nonce: arr(0x22),
            }),
        ] {
            let m = Message {
                chi,
                payer: arr(0x23),
                kappa: arr(0x24),
                rho: arr(0x25),
                slot,
            };
            cases.push(json!({
                "name": format!("{name}, {} mode", if slot.is_some() { "slot" } else { "key" }),
                "terms": terms_json(terms),
                "chi_preimage": h(&terms.preimage()),
                "chi": h(&chi),
                "payer": h(&m.payer),
                "kappa": h(&m.kappa),
                "rho": h(&m.rho),
                "slot": slot_json(&m.slot),
                "m": h(&m.encode()),
            }));
        }
    }
    let good = Message {
        chi: [1; 32],
        payer: [2; 20],
        kappa: [3; 20],
        rho: [4; 32],
        slot: None,
    }
    .encode();
    let mut refuse = Vec::new();
    let mut push = |name: &str, m: Vec<u8>, err: &str| {
        refuse.push(json!({ "name": name, "m": h(&m), "error": err }))
    };
    push("one byte short", good[..105].to_vec(), "length");
    let mut b = good.clone();
    b[0] = 0x02;
    push("version 2", b, "version");
    let mut b = good.clone();
    b[53] = 0x03;
    push("mode 3", b, "mode");
    let mut b = good.clone();
    b[53] = MODE_SLOT;
    push("slot mode at key-mode length", b, "length");
    json!({
        "version": VERSION,
        "description": "The key identifier chi from its terms, and the message m in key and slot mode (docs/spec/01-ticket.md, sections 1 and 2).",
        "cases": cases,
        "refuse": refuse,
    })
}

/// `hash_to_g1.json`: $H(m)$ over the framed message.
pub fn hash_to_g1() -> Value {
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("one byte", vec![0x61]),
        ("key-mode length", bytes_from(0x31, 106)),
        ("slot-mode length", bytes_from(0x32, 158)),
        ("long", bytes_from(0x33, 300)),
    ];
    let cases: Vec<Value> = inputs
        .iter()
        .map(|(name, m)| json!({ "name": name, "m": h(m), "framed": h(&bls::framed(m)), "h": h(&encode_g1(&bls::hash(m))) }))
        .collect();
    json!({
        "version": VERSION,
        "description": "H(m): RFC 9380 hash to G1 under the tag dst, over framed(m) = varint(len(namespace)) || namespace || m, which is Commonware's hash_with_namespace (docs/spec/02-schemes.md, section 4.1).",
        "namespace": h(bls::NAMESPACE),
        "dst": h(bls::DST),
        "cases": cases,
    })
}

fn pad(fe: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[16..].copy_from_slice(fe);
    out
}

/// A field element below $p$ from a counter.
fn field_element(tag: u8, counter: u32) -> [u8; 48] {
    let mut x: [u8; 48] = bytes_from(tag.wrapping_add(counter as u8), 48)
        .try_into()
        .unwrap();
    x[0] %= 0x1a;
    x[1] = counter as u8;
    x
}

/// A G1 point on the curve but outside the subgroup. Decompression checks
/// only that the point is on the curve, so the first x whose point lies
/// outside the subgroup is taken.
fn g1_outside_subgroup() -> [u8; 128] {
    for counter in 0..1000u32 {
        let mut c = field_element(0x41, counter);
        c[0] |= 0x80;
        let mut a = blst::blst_p1_affine::default();
        // SAFETY: `c` is 48 valid bytes.
        if unsafe { blst::blst_p1_uncompress(&mut a, c.as_ptr()) } != blst::BLST_ERROR::BLST_SUCCESS
        {
            continue;
        }
        // SAFETY: `a` was initialised by a successful decompression.
        if unsafe { blst::blst_p1_affine_in_g1(&a) } {
            continue;
        }
        let mut raw = [0u8; 96];
        // SAFETY: the buffer holds 96 bytes.
        unsafe { blst::blst_p1_affine_serialize(raw.as_mut_ptr(), &a) };
        let mut out = [0u8; 128];
        out[..64].copy_from_slice(&pad(&raw[..48]));
        out[64..].copy_from_slice(&pad(&raw[48..]));
        return out;
    }
    unreachable!("most points on the curve lie outside the subgroup")
}

/// A G2 point on the curve but outside the subgroup, found the same way.
fn g2_outside_subgroup() -> [u8; 256] {
    for counter in 0..1000u32 {
        let mut c = [0u8; 96];
        c[..48].copy_from_slice(&field_element(0x42, counter));
        c[48..].copy_from_slice(&field_element(0x43, counter));
        c[0] |= 0x80;
        let mut a = blst::blst_p2_affine::default();
        // SAFETY: `c` is 96 valid bytes.
        if unsafe { blst::blst_p2_uncompress(&mut a, c.as_ptr()) } != blst::BLST_ERROR::BLST_SUCCESS
        {
            continue;
        }
        // SAFETY: `a` was initialised by a successful decompression.
        if unsafe { blst::blst_p2_affine_in_g2(&a) } {
            continue;
        }
        let mut raw = [0u8; 192];
        // SAFETY: the buffer holds 192 bytes.
        unsafe { blst::blst_p2_affine_serialize(raw.as_mut_ptr(), &a) };
        let mut out = [0u8; 256];
        out[..64].copy_from_slice(&pad(&raw[48..96]));
        out[64..128].copy_from_slice(&pad(&raw[..48]));
        out[128..192].copy_from_slice(&pad(&raw[144..]));
        out[192..].copy_from_slice(&pad(&raw[96..144]));
        return out;
    }
    unreachable!("most points on the curve lie outside the subgroup")
}

fn point_case<F: Fn(&[u8]) -> Result<(), &'static str>>(
    name: &str,
    bytes: &[u8],
    check: &F,
) -> Value {
    let error = check(bytes).err();
    json!({ "name": name, "bytes": h(bytes), "error": error })
}

/// `points.json`: points that decode, and every refusal rule, in G1 and G2.
pub fn points() -> Value {
    let g1 = |b: &[u8]| decode_g1(b).map(|_| ()).map_err(|e| e.code());
    let g2 = |b: &[u8]| decode_g2(b).map(|_| ()).map_err(|e| e.code());
    let gen1 = encode_g1(&G1::generator());
    let hashed = encode_g1(&bls::hash(b"a point"));
    let mut g1_cases = vec![
        point_case("generator", &gen1, &g1),
        point_case("a hashed point", &hashed, &g1),
        point_case("one byte short", &gen1[..127], &g1),
        point_case("one byte long", &[gen1.as_slice(), &[0]].concat(), &g1),
    ];
    let mut b = gen1;
    b[15] = 1;
    g1_cases.push(point_case("nonzero padding in x", &b, &g1));
    let mut b = gen1;
    b[64] = 0x80;
    g1_cases.push(point_case("nonzero padding in y", &b, &g1));
    let mut b = gen1;
    b[16..64].copy_from_slice(&P_BE);
    g1_cases.push(point_case("x equal to p", &b, &g1));
    g1_cases.push(point_case("infinity", &[0u8; 128], &g1));
    let mut b = gen1;
    b[127] ^= 1;
    g1_cases.push(point_case("y changed: off the curve", &b, &g1));
    g1_cases.push(point_case(
        "on the curve, outside the subgroup",
        &g1_outside_subgroup(),
        &g1,
    ));

    let gen2 = encode_g2(&G2::generator());
    let key = encode_g2(&(G2::generator() * &Scalar::map(b"vectors", b"a key")));
    let mut g2_cases = vec![
        point_case("generator", &gen2, &g2),
        point_case("a key", &key, &g2),
        point_case("one byte short", &gen2[..255], &g2),
    ];
    for (i, name) in ["x.c0", "x.c1", "y.c0", "y.c1"].iter().enumerate() {
        let mut b = gen2;
        b[64 * i] = 1;
        g2_cases.push(point_case(&format!("nonzero padding in {name}"), &b, &g2));
    }
    let mut b = gen2;
    b[80..128].copy_from_slice(&P_BE);
    g2_cases.push(point_case("x.c1 equal to p", &b, &g2));
    g2_cases.push(point_case("infinity", &[0u8; 256], &g2));
    let mut b = gen2;
    b[255] ^= 1;
    g2_cases.push(point_case("y changed: off the curve", &b, &g2));
    let mut b = gen2;
    b.copy_within(16..64, 80);
    b[16..64].copy_from_slice(&gen2[80..128]);
    g2_cases.push(point_case("x.c0 and x.c1 swapped", &b, &g2));
    g2_cases.push(point_case(
        "on the curve, outside the subgroup",
        &g2_outside_subgroup(),
        &g2,
    ));
    json!({
        "version": VERSION,
        "description": "EIP-2537 encodings: points that decode (error null), and each refusal rule (docs/spec/01-ticket.md, section 6). Rules are checked in the order length, padding, not_in_field, infinity, not_on_curve, not_in_subgroup.",
        "g1": g1_cases,
        "g2": g2_cases,
    })
}

fn share_json(sharing: &Sharing<MinSig>, s: &Share) -> Value {
    json!({
        "index": s.index.get(),
        "x": s.private.expose(scalar_hex),
        "pk": h(&encode_g2(&sharing.partial_public(s.index).unwrap())),
    })
}

fn partial_json(p: &PartialSignature<MinSig>) -> Value {
    json!({ "index": p.index.get(), "s": h(&encode_g1(&p.value)) })
}

/// Issues one ticket through a quorum, returning it and its vector.
fn issue(
    key: &VectorKey,
    name: &str,
    seed: [u8; 32],
    path: Path,
    slot: Option<Slot>,
    quorum: &[usize],
) -> (Ticket, Value) {
    let req = request(&seed, path, slot).unwrap();
    let partials: Vec<_> = quorum
        .iter()
        .map(|&i| bls::answer(&key.shares[i], &req.request))
        .collect();
    let response = bls::combine(&key.sharing, &partials).unwrap();
    let m = req.message.encode();
    let ticket = finish(key.sharing.public(), req.clone(), &response).unwrap();
    let v = json!({
        "name": name,
        "seed": h(&seed),
        "path": { "chi": h(&path.chi), "payer": h(&path.payer), "mode": path.mode, "index": path.index },
        "slot": slot_json(&slot),
        "kappa_secret": h(&req.secrets.kappa_secret),
        "kappa": h(&req.secrets.kappa),
        "r": scalar_hex(&req.secrets.r),
        "rho": h(&req.secrets.rho),
        "m": h(&m),
        "h": h(&encode_g1(&bls::hash(&m))),
        "request": h(&encode_g1(&req.request)),
        "quorum": quorum.iter().map(|&i| key.shares[i].index.get()).collect::<Vec<_>>(),
        "partials": partials.iter().map(partial_json).collect::<Vec<_>>(),
        "response": h(&encode_g1(&response)),
        "sigma": h(&encode_g1(&ticket.sigma)),
        "pay": h(&ticket.pay().encode()),
    });
    (ticket, v)
}

fn verify_code(pk: &[u8], m: &[u8], sigma: &[u8]) -> Option<&'static str> {
    bls::BlindBls::verify(pk, m, sigma).err().map(|e| e.code())
}

fn answer_code(pk: &[u8], b: &[u8], s: &[u8]) -> Option<&'static str> {
    bls::BlindBls::check_answer(pk, b, s)
        .err()
        .map(|e| e.code())
}

/// The tickets every other vector file builds on.
pub fn issued(key: &VectorKey) -> Vec<(Ticket, Value)> {
    let chi = key.terms.chi();
    let payer_4337: [u8; 20] = arr(0x51);
    let payer_frames: [u8; 20] = arr(0x52);
    let slot = Slot {
        sender: arr(0x53),
        nonce: word(7),
    };
    vec![
        issue(
            key,
            "key mode, quorum 1 2 3",
            arr(0x61),
            Path {
                chi,
                payer: payer_4337,
                mode: MODE_KEY,
                index: 0,
            },
            None,
            &[0, 1, 2],
        ),
        issue(
            key,
            "key mode, index 1, quorum 2 3 4",
            arr(0x61),
            Path {
                chi,
                payer: payer_4337,
                mode: MODE_KEY,
                index: 1,
            },
            None,
            &[1, 2, 3],
        ),
        issue(
            key,
            "slot mode, quorum 1 3 4",
            arr(0x62),
            Path {
                chi,
                payer: payer_frames,
                mode: MODE_SLOT,
                index: 0,
            },
            Some(slot),
            &[0, 2, 3],
        ),
        issue(
            key,
            "key mode, all four answer",
            arr(0x63),
            Path {
                chi,
                payer: payer_4337,
                mode: MODE_KEY,
                index: 9,
            },
            None,
            &[0, 1, 2, 3],
        ),
    ]
}

/// `tickets.json`: the key, issuance through a quorum, and verification.
pub fn tickets() -> Value {
    let key = vector_key();
    let pk = encode_g2(key.sharing.public());
    let issued = issued(&key);
    let cases: Vec<Value> = issued.iter().map(|t| t.1.clone()).collect();
    let t0 = &issued[0].0;
    let m0 = t0.request.message.encode();
    let s0 = encode_g1(&t0.sigma);
    let other_pk = encode_g2(&(G2::generator() * &Scalar::map(b"vectors", b"another key")));
    let mut verify_refuse = Vec::new();
    let mut push = |name: &str, pk: &[u8], m: &[u8], sigma: &[u8]| {
        verify_refuse.push(json!({ "name": name, "pk": h(pk), "m": h(m), "sigma": h(sigma), "error": verify_code(pk, m, sigma) }));
    };
    let mut m = m0.clone();
    m[105] ^= 1;
    push("message changed in its last byte", &pk, &m, &s0);
    let mut m = m0.clone();
    m[40] ^= 1;
    push("another payer", &pk, &m, &s0);
    push("another key", &other_pk, &m0, &s0);
    push(
        "ticket of another message",
        &pk,
        &m0,
        &encode_g1(&issued[1].0.sigma),
    );
    push(
        "the blinded request instead of the ticket",
        &pk,
        &m0,
        &encode_g1(&t0.request.request),
    );
    push(
        "the unblinded answer is not the answer",
        &pk,
        &m0,
        &encode_g1(
            &bls::combine(
                &key.sharing,
                &[
                    bls::answer(&key.shares[0], &t0.request.request),
                    bls::answer(&key.shares[1], &t0.request.request),
                    bls::answer(&key.shares[2], &t0.request.request),
                ],
            )
            .unwrap(),
        ),
    );
    push("ticket at infinity", &pk, &m0, &[0u8; 128]);
    push(
        "ticket outside the subgroup",
        &pk,
        &m0,
        &g1_outside_subgroup(),
    );
    push("key outside the subgroup", &g2_outside_subgroup(), &m0, &s0);
    push("key at infinity", &[0u8; 256], &m0, &s0);

    // Answers: the issuer contract's check, and the check of one partial.
    let b0 = encode_g1(&t0.request.request);
    let r0 = bls::combine(
        &key.sharing,
        &[
            bls::answer(&key.shares[0], &t0.request.request),
            bls::answer(&key.shares[1], &t0.request.request),
            bls::answer(&key.shares[2], &t0.request.request),
        ],
    )
    .unwrap();
    let mut answer_cases = Vec::new();
    let mut push = |name: &str, b: &[u8], s: &[u8]| {
        answer_cases.push(json!({ "name": name, "pk": h(&pk), "request": h(b), "response": h(s), "error": answer_code(&pk, b, s) }));
    };
    push("the combined answer", &b0, &encode_g1(&r0));
    push(
        "one issuer's partial alone",
        &b0,
        &encode_g1(&bls::answer(&key.shares[0], &t0.request.request).value),
    );
    push(
        "the answer to another request",
        &b0,
        &encode_g1(
            &bls::combine(
                &key.sharing,
                &[
                    bls::answer(&key.shares[0], &issued[1].0.request.request),
                    bls::answer(&key.shares[1], &issued[1].0.request.request),
                    bls::answer(&key.shares[2], &issued[1].0.request.request),
                ],
            )
            .unwrap(),
        ),
    );
    push("the request itself", &b0, &b0);
    push("answer at infinity", &b0, &[0u8; 128]);
    push("request at infinity", &[0u8; 128], &encode_g1(&r0));

    let mut partial_cases = Vec::new();
    for (i, share) in key.shares.iter().enumerate() {
        let p = bls::answer(share, &t0.request.request);
        partial_cases.push(json!({ "name": format!("issuer {} answers", share.index.get()), "index": p.index.get(), "request": h(&b0), "partial": h(&encode_g1(&p.value)), "valid": bls::check_partial(&key.sharing, &t0.request.request, &p).is_ok() }));
        if i == 0 {
            let wrong = PartialSignature {
                index: key.shares[1].index,
                value: p.value,
            };
            partial_cases.push(json!({ "name": "issuer 1's partial claimed as issuer 2's", "index": wrong.index.get(), "request": h(&b0), "partial": h(&encode_g1(&wrong.value)), "valid": bls::check_partial(&key.sharing, &t0.request.request, &wrong).is_ok() }));
        }
    }

    json!({
        "version": VERSION,
        "description": "Threshold blind BLS (docs/spec/02-schemes.md, section 4.1). The key comes from a key generation among four issuers, quorum three; its shares are given so another implementation can recompute the answers. Each case derives kappa, r and rho from its seed and path (crates/ticket-wallet), blinds m, collects the quorum's partial answers, combines them at zero, and unblinds. Shares are evaluated at index + 1.",
        "key": {
            "n": key.shares.len(),
            "t": key.sharing.required(),
            "terms": terms_json(&key.terms),
            "chi": h(&key.terms.chi()),
            "pk": h(&pk),
            "shares": key.shares.iter().map(|s| share_json(&key.sharing, s)).collect::<Vec<_>>(),
        },
        "wallet": { "dst_kappa": h(ticket_wallet::DST_KAPPA), "dst_blind": h(ticket_wallet::DST_BLIND), "dst_salt": h(ticket_wallet::DST_SALT) },
        "cases": cases,
        "verify_refuse": verify_refuse,
        "answers": answer_cases,
        "partials": partial_cases,
    })
}

/// `batch.json`: weighted batch verification, with the failing items found
/// by bisection.
pub fn batch() -> Value {
    let key = vector_key();
    let pk = encode_g2(key.sharing.public());
    let tickets: Vec<(Vec<u8>, G1)> = issued(&key)
        .iter()
        .map(|(t, _)| (t.request.message.encode(), t.sigma))
        .collect();
    let mut sets = Vec::new();
    let mut add = |name: &str, items: Vec<(Vec<u8>, G1)>| {
        let transcript: Vec<Vec<u8>> = items
            .iter()
            .map(|(m, s)| [m.as_slice(), &encode_g1(s)].concat())
            .collect();
        let cs = bls::transcript_coefficients(&pk, &transcript);
        let bad = bls::batch_verify(key.sharing.public(), &items, &cs);
        sets.push(json!({
            "name": name,
            "items": items.iter().map(|(m, s)| json!({ "m": h(m), "sigma": h(&encode_g1(s)) })).collect::<Vec<_>>(),
            "coefficients": cs.iter().map(|c| h(&c.to_be_bytes())).collect::<Vec<_>>(),
            "bad": bad,
        }));
    };
    add("all valid", tickets.clone());
    let mut t = tickets.clone();
    t[1].1 = t[0].1;
    add("item 1 carries item 0's ticket", t);
    let mut t = tickets.clone();
    t[0].0[105] ^= 1;
    t[3].0[1] ^= 1;
    add("items 0 and 3 changed", t);
    let mut t = tickets.clone();
    // Two errors that cancel in an unweighted sum: swap two tickets.
    let s = t[0].1;
    t[0].1 = t[2].1;
    t[2].1 = s;
    add(
        "two tickets swapped, which an unweighted sum would accept",
        t,
    );
    json!({
        "version": VERSION,
        "description": "Batch verification under one key (docs/spec/02-schemes.md, section 4.1). Coefficients come from the transcript: seed = keccak256(tag || pk || item...), item = m || sigma, and coefficient i is the first 16 bytes of keccak256(seed || uint32(i)), zero replaced by one. bad lists the failing items, found by bisection.",
        "tag": h(bls::BATCH_TAG),
        "pk": h(&pk),
        "sets": sets,
    })
}

fn op_json(op: &PackedUserOperation) -> Value {
    json!({
        "sender": h(&op.sender),
        "nonce": h(&op.nonce),
        "init_code": h(&op.init_code),
        "call_data": h(&op.call_data),
        "account_gas_limits": h(&op.account_gas_limits),
        "pre_verification_gas": h(&op.pre_verification_gas),
        "gas_fees": h(&op.gas_fees),
        "paymaster_and_data": h(&op.paymaster_and_data),
        "signature": h(&op.signature),
    })
}

fn gas_pair(hi: u128, lo: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..16].copy_from_slice(&hi.to_be_bytes());
    w[16..].copy_from_slice(&lo.to_be_bytes());
    w
}

/// `userop.json`: EntryPoint v0.9.0's `userOpHash` and $\kappa$'s binding.
pub fn user_ops() -> Value {
    let key = vector_key();
    let issued = issued(&key);
    let entry_point: [u8; 20] = hex::decode("433709009b8330fda32311df1c2afa402ed8d009")
        .unwrap()
        .try_into()
        .unwrap();
    let chain_id = word(11_155_111);
    let paymaster: [u8; 20] = issued[0].0.request.message.payer;
    let mut cases = Vec::new();
    let delegate: [u8; 20] = arr(0x71);
    let marker = |extra: &[u8]| {
        let mut c = vec![0x77, 0x02];
        if !extra.is_empty() {
            c.extend_from_slice(&[0u8; 18]);
            c.extend_from_slice(extra);
        }
        c
    };
    // (name, initCode, the EIP-7702 delegate, which ticket pays)
    type Variant = (&'static str, Vec<u8>, Option<[u8; 20]>, usize);
    let variants: Vec<Variant> = vec![
        ("plain account, ticket 0", vec![], None, 0),
        (
            "EIP-7702 marker only, ticket 1",
            marker(&[]),
            Some(delegate),
            1,
        ),
        (
            "EIP-7702 marker with init call data, ticket 3",
            marker(b"\x8d\xa5\xcb\x5b"),
            Some(delegate),
            3,
        ),
    ];
    for (name, init_code, delegate, t) in variants {
        let ticket = &issued[t].0;
        let mut signed = paymaster.to_vec();
        signed.extend_from_slice(&200_000u128.to_be_bytes());
        signed.extend_from_slice(&60_000u128.to_be_bytes());
        signed.extend_from_slice(&ticket.pay().encode());
        let mut op = PackedUserOperation {
            sender: arr(0x72),
            nonce: word(0),
            init_code,
            call_data: bytes_from(0x73, 68),
            account_gas_limits: gas_pair(150_000, 90_000),
            pre_verification_gas: word(50_000),
            gas_fees: gas_pair(1_000_000_000, 30_000_000_000),
            // The hash covers the magic when a paymaster signature is
            // present, so it is computed with the suffix in place. Its
            // signature bytes and length are left out, so any will do.
            paymaster_and_data: userop::append_paymaster_signature(&signed, &[0u8; 65]),
            signature: bytes_from(0x74, 65),
        };
        let hash = userop::user_op_hash(&op, &entry_point, &chain_id, delegate).unwrap();
        let binding = ticket.bind(&hash).unwrap();
        op.paymaster_and_data = userop::append_paymaster_signature(&signed, &binding);
        assert_eq!(
            userop::user_op_hash(&op, &entry_point, &chain_id, delegate).unwrap(),
            hash
        );
        cases.push(json!({
            "name": name,
            "op": op_json(&op),
            "delegate": delegate.map(|d| h(&d)),
            "signed_paymaster_data": h(&signed),
            "paymaster_data_keccak": h(&userop::paymaster_data_keccak(&op.paymaster_and_data).unwrap()),
            "domain_separator": h(&userop::domain_separator(&chain_id, &entry_point)),
            "struct_hash": h(&userop::struct_hash(&op, delegate).unwrap()),
            "user_op_hash": h(&hash),
            "kappa_secret": h(&ticket.request.secrets.kappa_secret),
            "kappa": h(&ticket.request.secrets.kappa),
            "binding": h(&binding),
        }));
    }
    let base: [u8; 32] = keccak256(b"a userOpHash");
    let sk = issued[0].0.request.secrets.kappa_secret;
    let kappa = issued[0].0.request.secrets.kappa;
    let sig = binding::sign_hash(&sk, &base).unwrap();
    let code = |hash: &[u8; 32], s: &[u8]| binding::check(&kappa, hash, s).err().map(|e| e.code());
    let mut refuse = Vec::new();
    let mut push = |name: &str, hash: [u8; 32], s: Vec<u8>| {
        refuse.push(json!({ "name": name, "kappa": h(&kappa), "hash": h(&hash), "signature": h(&s), "error": code(&hash, &s) }))
    };
    push("valid", base, sig.to_vec());
    let mut other = base;
    other[0] ^= 1;
    push("signed another hash", other, sig.to_vec());
    let mut b = sig;
    b[64] = 29;
    push("v is 29", base, b.to_vec());
    let mut b = sig;
    b[64] = 1;
    push("v is 1", base, b.to_vec());
    push("64 bytes", base, sig[..64].to_vec());
    // The same signature with s replaced by n - s and v flipped.
    let n = ticket_wallet::SECP256K1_N;
    let s: Vec<u8> = {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = n[i] as i16 - sig[32 + i] as i16 - borrow;
            borrow = if d < 0 { 1 } else { 0 };
            out[i] = (d + 256 * borrow) as u8;
        }
        out.to_vec()
    };
    let mut b = sig;
    b[32..64].copy_from_slice(&s);
    b[64] = if sig[64] == 27 { 28 } else { 27 };
    push("high s", base, b.to_vec());
    let mut b = sig;
    b[32..64].copy_from_slice(&[0u8; 32]);
    push("s is zero", base, b.to_vec());
    json!({
        "version": VERSION,
        "description": "EntryPoint v0.9.0's userOpHash (tag v0.9.0, commit b36a1ed52ae00da6f8a4c8d50181e2877e4fa410 of eth-infinitism/account-abstraction), with the paymaster signature left out, and kappa's binding: a 65-byte r || s || v signature over userOpHash itself, low s, v in {27, 28} (docs/spec/06-route-4337.md, sections 1 and 2). paymaster_and_data is the paymaster, its two gas limits, the pay bytes, then the binding with its uint16 length and the magic.",
        "entry_point": h(&entry_point),
        "chain_id": h(&chain_id),
        "magic": h(&userop::PAYMASTER_SIG_MAGIC),
        "cases": cases,
        "refuse": refuse,
    })
}

/// Every vector file, by name.
pub fn all() -> Vec<(&'static str, Value)> {
    vec![
        ("messages.json", messages()),
        ("hash_to_g1.json", hash_to_g1()),
        ("points.json", points()),
        ("tickets.json", tickets()),
        ("batch.json", batch()),
        ("userop.json", user_ops()),
        ("admission-4337.json", admission::admission()),
    ]
}

/// Pretty JSON with a trailing newline.
pub fn render(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    s
}

/// A seeded generator, for the measurements.
pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// A random nonzero scalar.
pub fn random_scalar(rng: &mut ChaCha20Rng) -> Scalar {
    loop {
        let s = Scalar::random(&mut *rng);
        if s != Scalar::zero() {
            return s;
        }
    }
}
