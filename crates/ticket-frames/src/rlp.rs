//! The RLP encoding, as much of it as a frame transaction needs.

/// An RLP item: a byte string or a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    /// An unsigned integer: big-endian, no leading zeros, zero as the empty string.
    pub fn uint(be: &[u8]) -> Item {
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        Item::Bytes(be[first..].to_vec())
    }

    pub fn u64(x: u64) -> Item {
        Item::uint(&x.to_be_bytes())
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Item::Bytes(b) if b.len() == 1 && b[0] < 0x80 => b.clone(),
            Item::Bytes(b) => [header(0x80, b.len()), b.clone()].concat(),
            Item::List(items) => {
                let body: Vec<u8> = items.iter().flat_map(Item::encode).collect();
                [header(0xc0, body.len()), body].concat()
            }
        }
    }
}

fn header(base: u8, len: usize) -> Vec<u8> {
    if len <= 55 {
        return vec![base + len as u8];
    }
    let be = (len as u64).to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out = vec![base + 55 + (8 - first) as u8];
    out.extend_from_slice(&be[first..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_yellow_paper_examples() {
        assert_eq!(Item::Bytes(b"dog".to_vec()).encode(), b"\x83dog");
        assert_eq!(Item::u64(0).encode(), vec![0x80]);
        assert_eq!(Item::u64(15).encode(), vec![0x0f]);
        assert_eq!(Item::u64(1024).encode(), vec![0x82, 0x04, 0x00]);
        assert_eq!(Item::List(vec![]).encode(), vec![0xc0]);
        let cat_dog = Item::List(vec![
            Item::Bytes(b"cat".to_vec()),
            Item::Bytes(b"dog".to_vec()),
        ]);
        assert_eq!(cat_dog.encode(), b"\xc8\x83cat\x83dog");
        let long = Item::Bytes(vec![b'a'; 56]).encode();
        assert_eq!(&long[..2], &[0xb8, 56]);
    }
}
