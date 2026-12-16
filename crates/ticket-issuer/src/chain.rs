//! What the issuer daemon needs of a chain: JSON-RPC over plain HTTP to a
//! local node, EIP-1559 transactions signed with a local key, the issuer
//! contract's `answer` call, and its purchase logs.
//!
//! The HTTP client speaks HTTP/1.0, so a node answers with the whole body and
//! closes the connection. It is meant for a node on the same machine: it has
//! no TLS.

use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};
use ticket_core::{binding, keccak256};
use ticket_frames::rlp::Item;

/// Why a call to the chain failed.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("http: {0}")]
    Http(String),
    #[error("rpc {method}: {error}")]
    Rpc { method: String, error: String },
    #[error("bad response: {0}")]
    Bad(String),
}

fn bad(e: impl std::fmt::Display) -> ChainError {
    ChainError::Bad(e.to_string())
}

/// Posts `body` to `url` (`http://host:port[/path]`) and returns the body of
/// the answer.
pub fn post(url: &str, body: &str) -> Result<String, ChainError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| ChainError::Http(format!("not an http URL: {url}")))?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut s = TcpStream::connect(host).map_err(|e| ChainError::Http(e.to_string()))?;
    s.set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|e| ChainError::Http(e.to_string()))?;
    write!(
        s,
        "POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| ChainError::Http(e.to_string()))?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)
        .map_err(|e| ChainError::Http(e.to_string()))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ChainError::Http("no header end".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let mut payload = raw[split + 4..].to_vec();
    if !head.starts_with("http/1.1 200") && !head.starts_with("http/1.0 200") {
        return Err(ChainError::Http(
            head.lines().next().unwrap_or("").to_string(),
        ));
    }
    if head.contains("transfer-encoding: chunked") {
        payload = dechunk(&payload)?;
    }
    String::from_utf8(payload).map_err(bad)
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, ChainError> {
    let mut out = Vec::new();
    loop {
        let eol = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| bad("chunk"))?;
        let size_text = String::from_utf8_lossy(&b[..eol]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(bad)?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            return Err(bad("short chunk"));
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

/// A node, by its JSON-RPC URL.
#[derive(Clone, Debug)]
pub struct Node {
    pub url: String,
}

impl Node {
    pub fn call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let out: Value = serde_json::from_str(&post(&self.url, &body.to_string())?).map_err(bad)?;
        if let Some(e) = out.get("error") {
            return Err(ChainError::Rpc {
                method: method.into(),
                error: e.to_string(),
            });
        }
        Ok(out.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn block_number(&self) -> Result<u64, ChainError> {
        quantity(&self.call("eth_blockNumber", json!([]))?)
    }
}

/// A hex quantity or data string as a u64 (big quantities are refused).
pub fn quantity(v: &Value) -> Result<u64, ChainError> {
    let s = v.as_str().ok_or_else(|| bad("not a string"))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(bad)
}

/// A hex quantity as a u128.
pub fn quantity128(v: &Value) -> Result<u128, ChainError> {
    let s = v.as_str().ok_or_else(|| bad("not a string"))?;
    u128::from_str_radix(s.trim_start_matches("0x"), 16).map_err(bad)
}

pub fn unhex(s: &str) -> Result<Vec<u8>, ChainError> {
    hex::decode(s.trim_start_matches("0x")).map_err(bad)
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// A 32-byte big-endian word for a u64.
pub fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The ABI encoding of `answer(bytes32 chi, uint256[] ids, bytes[] reqs,
/// bytes[] resps)`, with its selector.
pub fn answer_call(
    chi: &[u8; 32],
    ids: &[u64],
    reqs: &[[u8; 128]],
    resps: &[[u8; 128]],
) -> Vec<u8> {
    let selector = &keccak256(b"answer(bytes32,uint256[],bytes[],bytes[])")[..4];
    let uints = |xs: &[u64]| -> Vec<u8> {
        let mut out = word_u64(xs.len() as u64).to_vec();
        for &x in xs {
            out.extend_from_slice(&word_u64(x));
        }
        out
    };
    // A bytes[] of 128-byte items: the length, the offsets, then each item as
    // its length and its four words.
    let byte_array = |xs: &[[u8; 128]]| -> Vec<u8> {
        let mut out = word_u64(xs.len() as u64).to_vec();
        for i in 0..xs.len() {
            out.extend_from_slice(&word_u64((32 * xs.len() + i * 160) as u64));
        }
        for x in xs {
            out.extend_from_slice(&word_u64(128));
            out.extend_from_slice(x);
        }
        out
    };
    let a = uints(ids);
    let b = byte_array(reqs);
    let c = byte_array(resps);
    let mut out = selector.to_vec();
    out.extend_from_slice(chi);
    out.extend_from_slice(&word_u64(128));
    out.extend_from_slice(&word_u64((128 + a.len()) as u64));
    out.extend_from_slice(&word_u64((128 + a.len() + b.len()) as u64));
    out.extend(a);
    out.extend(b);
    out.extend(c);
    out
}

/// The topic of each issuer contract event the daemon reads.
pub fn topic(signature: &str) -> [u8; 32] {
    keccak256(signature.as_bytes())
}

/// An EIP-1559 transaction.
pub struct Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub tip: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

impl Tx {
    fn fields(&self) -> Vec<Item> {
        vec![
            Item::u64(self.chain_id),
            Item::u64(self.nonce),
            Item::uint(&self.tip.to_be_bytes()),
            Item::uint(&self.max_fee.to_be_bytes()),
            Item::u64(self.gas),
            Item::Bytes(self.to.to_vec()),
            Item::uint(&self.value.to_be_bytes()),
            Item::Bytes(self.data.clone()),
            Item::List(vec![]),
        ]
    }

    /// The signed transaction, `0x02 || rlp([..., y_parity, r, s])`.
    pub fn sign(&self, secret: &[u8; 32]) -> Result<Vec<u8>, ChainError> {
        let unsigned = [vec![0x02], Item::List(self.fields()).encode()].concat();
        let sig = binding::sign_hash(secret, &keccak256(&unsigned)).map_err(bad)?;
        let mut f = self.fields();
        f.push(Item::u64((sig[64] - 27) as u64));
        f.push(Item::uint(&sig[..32]));
        f.push(Item::uint(&sig[32..64]));
        Ok([vec![0x02], Item::List(f).encode()].concat())
    }
}

/// The address of a local key.
pub fn address_of(secret: &[u8; 32]) -> Result<[u8; 20], ChainError> {
    binding::kappa_address(secret).map_err(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_call_layout() {
        let d = answer_call(
            &[1; 32],
            &[5, 6],
            &[[2; 128], [3; 128]],
            &[[4; 128], [5; 128]],
        );
        assert_eq!(
            &d[..4],
            &keccak256(b"answer(bytes32,uint256[],bytes[],bytes[])")[..4]
        );
        // Head: chi and three offsets; the ids at 128 (1 + 2 words).
        assert_eq!(&d[4 + 32..4 + 64], &word_u64(128));
        assert_eq!(&d[4 + 64..4 + 96], &word_u64(128 + 96));
        // reqs: 1 + 2 offset words + 2 * 5 words = 13 words.
        assert_eq!(&d[4 + 96..4 + 128], &word_u64(128 + 96 + 13 * 32));
        assert_eq!(d.len(), 4 + 128 + 96 + 2 * 13 * 32);
    }

    #[test]
    fn dechunks() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
    }
}
