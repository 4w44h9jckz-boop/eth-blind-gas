//! `admission-4337.json`: the ERC-4337 admission profile
//! (`docs/spec/07-admission.md`). Each vector is a node's state, an
//! operation, and the verdict, written here by hand. Making the file runs
//! the reference, `ticket-admission`, on every vector and stops if it
//! disagrees, so the reference does not write its own answers.

use serde_json::{Value, json};
use ticket_admission::{
    Chain, GRACE, Key, Node, Op, Payer, Pending, Verdict, admit, payer_address,
};
use ticket_core::{
    binding, bls,
    encoding::encode_g2,
    keccak256,
    message::{MODE_KEY, MODE_SLOT, Slot},
    userop::append_paymaster_signature,
};
use ticket_wallet::{Path, Ticket, finish, request};

use crate::{VectorKey, arr, h, vector_key, word};

const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

fn sub(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = if d < 0 { 1 } else { 0 };
        if d < 0 {
            d += 256;
        }
        out[i] = d as u8;
    }
    out
}

struct Issued {
    ticket: Ticket,
    secret: [u8; 32],
}

fn issue(key: &VectorKey, payer: [u8; 20], mode: u8, index: u64, slot: Option<Slot>) -> Issued {
    let seed: [u8; 32] = arr(0x6a);
    let path = Path {
        chi: key.terms.chi(),
        payer,
        mode,
        index,
    };
    let req = request(&seed, path, slot).unwrap();
    let partials: Vec<_> = [0usize, 1, 2]
        .iter()
        .map(|&i| bls::answer(&key.shares[i], &req.request))
        .collect();
    let response = bls::combine(&key.sharing, &partials).unwrap();
    let secret = req.secrets.kappa_secret;
    let ticket = finish(key.sharing.public(), req, &response).unwrap();
    Issued { ticket, secret }
}

/// `paymasterAndData`: the payer, its two gas limits, the pay bytes, and the
/// binding signature as EntryPoint v0.9's suffix, if any.
fn pmd(payer: &[u8; 20], pay: &[u8], binding: Option<&[u8]>) -> Vec<u8> {
    let mut signed = payer.to_vec();
    signed.extend_from_slice(&300_000u128.to_be_bytes());
    signed.extend_from_slice(&80_000u128.to_be_bytes());
    signed.extend_from_slice(pay);
    match binding {
        Some(sig) => append_paymaster_signature(&signed, sig),
        None => signed,
    }
}

#[derive(Clone)]
struct Case {
    name: String,
    chain: Chain,
    key: Option<Key>,
    payer: Payer,
    node: Node,
    op: Op,
    simulation: Option<&'static str>,
    verdict: &'static str,
    error: Option<&'static str>,
}

fn dec(v: u128) -> String {
    v.to_string()
}

impl Case {
    fn record(&self) -> Option<&'static str> {
        match (self.verdict, self.simulation) {
            ("simulate", Some("ok")) => Some("pending"),
            ("simulate", Some("fails")) => Some("used"),
            _ => None,
        }
    }

    fn json(&self) -> Value {
        json!({
            "name": self.name,
            "chain": {
                "issuer": h(&self.chain.issuer),
                "init_code_hash": h(&self.chain.init_code_hash),
                "now": self.chain.now,
                "min_stake": dec(self.chain.min_stake),
            },
            "key": self.key.as_ref().map(|k| json!({
                "pk": h(&k.pk),
                "start": k.start,
                "end": k.end,
                "denomination": dec(k.denomination),
                "stopped": k.stopped,
            })),
            "payer": {
                "address": h(&self.payer.address),
                "chi": self.payer.chi.map(|c| h(&c)),
                "deposit": dec(self.payer.deposit),
                "stake": dec(self.payer.stake),
                "unstake_delay": self.payer.unstake_delay,
                "spent": self.payer.spent.iter().map(|k| h(k)).collect::<Vec<_>>(),
            },
            "node": {
                "pending": self.node.pending.iter().map(|p| json!({
                    "payer": h(&p.payer),
                    "kappa": h(&p.kappa),
                    "sender": h(&p.sender),
                    "nonce": h(&p.nonce),
                })).collect::<Vec<_>>(),
                "used": self.node.used.iter().map(|(p, k)| json!({ "payer": h(p), "kappa": h(k) })).collect::<Vec<_>>(),
            },
            "op": {
                "sender": h(&self.op.sender),
                "nonce": h(&self.op.nonce),
                "paymaster_and_data": h(&self.op.paymaster_and_data),
                "user_op_hash": h(&self.op.user_op_hash),
                "max_cost": dec(self.op.max_cost),
            },
            "simulation": self.simulation,
            "expect": {
                "verdict": self.verdict,
                "error": self.error,
                "record": self.record(),
            },
        })
    }

    /// Runs the reference and checks it against the verdict written here.
    fn check(&self) {
        let got = admit(
            &self.chain,
            self.key.as_ref(),
            &self.payer,
            &self.node,
            &self.op,
        );
        let (verdict, error) = match &got {
            Verdict::NotTicket => ("not_ticket", None),
            Verdict::Refuse(r) => ("refuse", Some(r.code())),
            Verdict::Simulate { .. } => ("simulate", None),
        };
        assert_eq!(
            (verdict, error),
            (self.verdict, self.error),
            "the reference disagrees on {:?}",
            self.name
        );
    }
}

pub fn admission() -> Value {
    let key = vector_key();
    let chi = key.terms.chi();
    let issuer = key.terms.issuer;
    let init_code_hash: [u8; 32] = arr(0x71);
    let payer = payer_address(&issuer, &chi, &init_code_hash);
    let d: u128 = 2_000_000_000_000_000;
    let start = key.terms.start;
    let end = key.terms.end;

    let x: [u8; 20] = arr(0x81);
    let y: [u8; 20] = arr(0x82);
    let z: [u8; 20] = arr(0x83);
    let ka = issue(&key, payer, MODE_KEY, 0, None);
    let kb = issue(&key, payer, MODE_KEY, 1, None);
    let ss = issue(
        &key,
        payer,
        MODE_SLOT,
        2,
        Some(Slot {
            sender: z,
            nonce: word(0),
        }),
    );
    let kappa_a = ka.ticket.request.secrets.kappa;
    let kappa_b = kb.ticket.request.secrets.kappa;
    let kappa_s = ss.ticket.request.secrets.kappa;

    let chain = Chain {
        issuer,
        init_code_hash,
        now: start + 1_000,
        min_stake: 10_000_000_000_000_000,
    };
    let the_key = Key {
        pk: encode_g2(key.sharing.public()).to_vec(),
        start,
        end,
        denomination: d,
        stopped: false,
    };
    let the_payer = Payer {
        address: payer,
        chi: Some(chi),
        deposit: 4 * d,
        stake: 1_000_000_000_000_000_000,
        unstake_delay: 86_400,
        spent: vec![],
    };

    // An operation carrying `pay`, bound by `secret` over its own hash.
    let op =
        |name: &str, sender: [u8; 20], nonce: [u8; 32], pay: &[u8], secret: Option<&[u8; 32]>| {
            let hash = keccak256(format!("admission vector: {name}").as_bytes());
            let sig = secret.map(|s| binding::sign_hash(s, &hash).unwrap().to_vec());
            Op {
                sender,
                nonce,
                paymaster_and_data: pmd(&payer, pay, sig.as_deref()),
                user_op_hash: hash,
                max_cost: d / 2,
            }
        };
    let pay_a = ka.ticket.pay().encode();
    let pay_s = ss.ticket.pay().encode();

    let base = |name: &str| Case {
        name: name.to_string(),
        chain: chain.clone(),
        key: Some(the_key.clone()),
        payer: the_payer.clone(),
        node: Node::default(),
        op: op(name, x, word(0), &pay_a, Some(&ka.secret)),
        simulation: None,
        verdict: "refuse",
        error: None,
    };
    let admit_ok = |mut c: Case| {
        c.verdict = "simulate";
        c.error = None;
        c.simulation = Some("ok");
        c
    };
    let refuse = |mut c: Case, code: &'static str| {
        c.verdict = "refuse";
        c.error = Some(code);
        c
    };

    let mut cases: Vec<Case> = vec![];

    // Admitted.
    cases.push(admit_ok(base("key mode, valid")));
    {
        let name = "slot mode, valid";
        let mut c = base(name);
        c.op = op(name, z, word(0), &pay_s, Some(&ss.secret));
        cases.push(admit_ok(c));
    }

    // A-1: not a ticket payer.
    {
        let mut c = base("no paymaster");
        c.op.paymaster_and_data = vec![];
        c.verdict = "not_ticket";
        cases.push(c);
    }
    {
        let mut c = base("a paymaster with no CHI");
        c.payer.chi = None;
        c.verdict = "not_ticket";
        cases.push(c);
    }
    {
        let name = "a paymaster whose chi does not give its address";
        let mut c = base(name);
        let other: [u8; 20] = arr(0x99);
        c.payer.address = other;
        c.op.paymaster_and_data[..20].copy_from_slice(&other);
        c.verdict = "not_ticket";
        cases.push(c);
    }
    {
        let mut c = base("a chi the issuer contract does not have");
        c.key = None;
        c.verdict = "not_ticket";
        cases.push(c);
    }

    // A-2: the ticket, then the binding.
    {
        let name = "pay bytes one short";
        let mut c = base(name);
        c.op = op(
            name,
            x,
            word(0),
            &pay_a[..pay_a.len() - 1],
            Some(&ka.secret),
        );
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "an unknown mode byte";
        let mut c = base(name);
        let mut p = pay_a.clone();
        p[0] = 0x03;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "rho changed";
        let mut c = base(name);
        let mut p = pay_a.clone();
        p[21] ^= 0x01;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "sigma not a point";
        let mut c = base(name);
        let mut p = pay_a.clone();
        let last = p.len() - 1;
        p[last] ^= 0x01;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "a key-mode ticket at another payer's address in its message";
        let mut c = base(name);
        let other = issue(&key, arr(0x98), MODE_KEY, 3, None);
        c.op = op(
            name,
            x,
            word(0),
            &other.ticket.pay().encode(),
            Some(&other.secret),
        );
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "a slot-mode ticket from another sender";
        let mut c = base(name);
        c.op = op(name, y, word(0), &pay_s, Some(&ss.secret));
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "a slot-mode ticket at another nonce";
        let mut c = base(name);
        c.op = op(name, z, word(1), &pay_s, Some(&ss.secret));
        cases.push(refuse(c, "ErrTicketInvalid"));
    }
    {
        let name = "bound by another key";
        let mut c = base(name);
        c.op = op(name, x, word(0), &pay_a, Some(&kb.secret));
        cases.push(refuse(c, "ErrTicketUnbound"));
    }
    {
        let name = "no binding signature";
        let mut c = base(name);
        c.op = op(name, x, word(0), &pay_a, None);
        cases.push(refuse(c, "ErrTicketUnbound"));
    }
    {
        let name = "bound over another hash";
        let mut c = base(name);
        c.op.user_op_hash = keccak256(b"admission vector: another operation");
        cases.push(refuse(c, "ErrTicketUnbound"));
    }
    {
        let name = "a binding with high s";
        let mut c = base(name);
        let hash = c.op.user_op_hash;
        let mut sig = binding::sign_hash(&ka.secret, &hash).unwrap();
        let high = sub(&N, &sig[32..64]);
        sig[32..64].copy_from_slice(&high);
        sig[64] = if sig[64] == 27 { 28 } else { 27 };
        c.op.paymaster_and_data = pmd(&payer, &pay_a, Some(&sig));
        cases.push(refuse(c, "ErrTicketUnbound"));
    }
    {
        let name = "a binding of 64 bytes";
        let mut c = base(name);
        let hash = c.op.user_op_hash;
        let sig = binding::sign_hash(&ka.secret, &hash).unwrap();
        c.op.paymaster_and_data = pmd(&payer, &pay_a, Some(&sig[..64]));
        cases.push(refuse(c, "ErrTicketUnbound"));
    }

    // A-9: the shape the paymaster requires: a maximum cost of at most D.
    {
        let mut c = base("the maximum cost exactly D");
        c.op.max_cost = d;
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("the maximum cost a wei above D");
        c.op.max_cost = d + 1;
        cases.push(refuse(c, "ErrTicketShape"));
    }

    // A-3: the window. A stopped key is not refused.
    {
        let mut c = base("a second before start");
        c.chain.now = start - 1;
        cases.push(refuse(c, "ErrTicketWindow"));
    }
    {
        let mut c = base("at start");
        c.chain.now = start;
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("at end plus G");
        c.chain.now = end + GRACE;
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("a second after end plus G");
        c.chain.now = end + GRACE + 1;
        cases.push(refuse(c, "ErrTicketWindow"));
    }
    {
        let mut c = base("the key stopped, its payer still funded");
        c.key.as_mut().unwrap().stopped = true;
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("the key stopped, its payer dry");
        c.key.as_mut().unwrap().stopped = true;
        c.payer.deposit = d - 1;
        cases.push(refuse(c, "ErrPayerReserved"));
    }

    // A-8: the payer is staked.
    {
        let mut c = base("a stake below the chain's minimum");
        c.payer.stake = c.chain.min_stake - 1;
        cases.push(refuse(c, "ErrPayerUnstaked"));
    }
    {
        let mut c = base("an unstake delay below a day");
        c.payer.unstake_delay = 86_399;
        cases.push(refuse(c, "ErrPayerUnstaked"));
    }

    // A-6: one validation per ticket.
    {
        let mut c = base("a ticket whose operation failed simulation before");
        c.node.used = vec![(payer, kappa_a)];
        cases.push(refuse(c, "ErrTicketUsed"));
    }
    {
        let mut c = base("simulation fails after the ticket passed");
        c = admit_ok(c);
        c.simulation = Some("fails");
        cases.push(c);
    }

    // A-5: not already spent.
    {
        let mut c = base("a key-mode ticket recorded as spent");
        c.payer.spent = vec![kappa_a];
        cases.push(refuse(c, "ErrTicketSpent"));
    }
    {
        let name = "a slot-mode ticket whose kappa is in the spent record";
        let mut c = base(name);
        c.op = op(name, z, word(0), &pay_s, Some(&ss.secret));
        c.payer.spent = vec![kappa_s];
        cases.push(admit_ok(c));
    }

    // A-4: one pending operation per ticket.
    {
        let mut c = base("another sender's operation pending under the ticket");
        c.node.pending = vec![Pending {
            payer,
            kappa: kappa_a,
            sender: y,
            nonce: word(0),
        }];
        cases.push(refuse(c, "ErrTicketPending"));
    }
    {
        let mut c = base("a replacement from the same sender and nonce");
        c.node.pending = vec![Pending {
            payer,
            kappa: kappa_a,
            sender: x,
            nonce: word(0),
        }];
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("the same sender at another nonce under the ticket");
        c.node.pending = vec![Pending {
            payer,
            kappa: kappa_a,
            sender: x,
            nonce: word(1),
        }];
        cases.push(refuse(c, "ErrTicketPending"));
    }

    // A-7: D reserved per pending operation.
    let other_pending = Pending {
        payer,
        kappa: kappa_b,
        sender: y,
        nonce: word(0),
    };
    {
        let mut c = base("another ticket pending at the payer, deposit 4 D");
        c.node.pending = vec![other_pending.clone()];
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("another ticket pending at the payer, deposit 2 D");
        c.node.pending = vec![other_pending.clone()];
        c.payer.deposit = 2 * d;
        cases.push(admit_ok(c));
    }
    {
        let mut c = base("another ticket pending at the payer, deposit 2 D less a wei");
        c.node.pending = vec![other_pending.clone()];
        c.payer.deposit = 2 * d - 1;
        cases.push(refuse(c, "ErrPayerReserved"));
    }
    {
        let mut c = base("no deposit");
        c.payer.deposit = 0;
        cases.push(refuse(c, "ErrPayerReserved"));
    }

    // The order of the checks.
    {
        let name = "a junk ticket under a used kappa";
        let mut c = base(name);
        let mut p = pay_a.clone();
        p[21] ^= 0x01;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        c.node.used = vec![(payer, kappa_a)];
        cases.push(refuse(c, "ErrTicketUsed"));
    }
    {
        let name = "a junk ticket outside the window";
        let mut c = base(name);
        let mut p = pay_a.clone();
        p[21] ^= 0x01;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        c.chain.now = start - 1;
        cases.push(refuse(c, "ErrTicketWindow"));
    }
    {
        let name = "a junk ticket whose maximum cost is above D";
        let mut c = base(name);
        let mut p = pay_a.clone();
        p[21] ^= 0x01;
        c.op = op(name, x, word(0), &p, Some(&ka.secret));
        c.op.max_cost = d + 1;
        cases.push(refuse(c, "ErrTicketShape"));
    }
    {
        let mut c = base("a maximum cost above D under a used kappa");
        c.op.max_cost = d + 1;
        c.node.used = vec![(payer, kappa_a)];
        cases.push(refuse(c, "ErrTicketShape"));
    }
    {
        let mut c = base("a maximum cost above D outside the window");
        c.op.max_cost = d + 1;
        c.chain.now = start - 1;
        cases.push(refuse(c, "ErrTicketShape"));
    }
    {
        let mut c = base("spent and pending");
        c.payer.spent = vec![kappa_a];
        c.node.pending = vec![Pending {
            payer,
            kappa: kappa_a,
            sender: y,
            nonce: word(0),
        }];
        cases.push(refuse(c, "ErrTicketSpent"));
    }

    for c in &cases {
        c.check();
    }
    json!({
        "version": 2,
        "description": "The ERC-4337 admission profile (docs/spec/07-admission.md): a node's state, an operation, and the verdict before simulation. The checks run in the order A-1, A-9, A-3, A-8, A-6, A-5, A-4, A-7, A-2; the first that fails gives the error. user_op_hash is the EntryPoint's, taken as given. max_cost is the operation's maximum cost as EntryPoint v0.9 computes it: the sum of verificationGasLimit, callGasLimit, paymasterVerificationGasLimit, paymasterPostOpGasLimit and preVerificationGas, times maxFeePerGas. Amounts are decimal strings in wei, times Unix seconds. A verdict of simulate is followed by the simulation's outcome, and the node records the ticket as pending if it succeeds, and as used if it fails.",
        "grace": GRACE,
        "min_unstake_delay": ticket_admission::MIN_UNSTAKE_DELAY,
        "vectors": cases.iter().map(Case::json).collect::<Vec<_>>(),
    })
}
