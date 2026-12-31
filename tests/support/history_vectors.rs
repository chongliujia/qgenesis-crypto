//! H74. The public signed transfer corpus. The pin is independent of the input file.

use super::decode_hex;

pub(crate) const PIN: [u8; 32] = [
    0xbf, 0x56, 0x60, 0x4e, 0x0b, 0x7b, 0xeb, 0x4a, 0x69, 0x66, 0x09, 0x82, 0xf4, 0x58, 0xdc, 0xc0,
    0x82, 0x0d, 0xe8, 0xb0, 0xf6, 0x65, 0x46, 0x29, 0x6b, 0x25, 0x8b, 0xbb, 0x7e, 0x3b, 0x43, 0x5d,
];

pub(crate) const ORDER: [usize; 5] = [0, 1, 0, 2, 1];

const ROWS: [(&str, u64, u64); 7] = [
    ("first", 1250, 7),
    ("second", 250, 8),
    ("third", 500, 9),
    ("conflict", 1251, 7),
    ("overdraft", 751, 8),
    ("zero", 0, 8),
    ("route", 250, 8),
];

type Check<T> = Result<T, &'static str>;
type Body = [u8; 114];
type Signature = [u8; 3309];

pub(crate) struct Corpus {
    pub(crate) der: [u8; 1974],
    rows: [(Body, Signature); 7],
}

fn field<const N: usize>(text: &str) -> Check<[u8; N]> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("expected lowercase hex");
    }
    decode_hex(text)
}

fn expected(label: &str, amount: u64, sequence: u64) -> Body {
    let mut body = [0; 114];
    body[0] = 1;
    body[2..34].fill(0x11);
    body[34..66].fill(0x22);
    body[66..98].fill(0x33);
    if label == "route" {
        body[66] = 0x44;
    }
    body[98..106].copy_from_slice(&amount.to_le_bytes());
    body[106..114].copy_from_slice(&sequence.to_le_bytes());
    body
}

impl Corpus {
    pub(crate) fn load() -> Check<Self> {
        Self::parse(include_str!("../vectors/transfer-history.txt"))
    }

    pub(crate) fn parse(input: &str) -> Check<Self> {
        if input.len() != 51_934 {
            return Err("wrong corpus length");
        }
        let mut lines = input
            .strip_suffix('\n')
            .ok_or("expected final LF")?
            .split('\n');
        let der = field::<1974>(lines.next().ok_or("missing DER")?)?;
        if !der.starts_with(&[
            0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
        ]) {
            return Err("expected pure ML-DSA-65 SPKI");
        }
        let mut rows = [([0; 114], [0; 3309]); 7];
        for ((label, amount, sequence), row) in ROWS.into_iter().zip(&mut rows) {
            let mut fields = lines.next().ok_or("missing sample")?.split(' ');
            if fields.next() != Some(label) {
                return Err("wrong sample label");
            }
            let body = field(fields.next().ok_or("missing body")?)?;
            if body != expected(label, amount, sequence) {
                return Err("unexpected transfer");
            }
            let signature = field(fields.next().ok_or("missing signature")?)?;
            if fields.next().is_some() {
                return Err("extra field");
            }
            *row = (body, signature);
        }
        if lines.next().is_some() {
            return Err("extra sample");
        }
        Ok(Self { der, rows })
    }

    pub(crate) fn item(&self, index: usize) -> Check<(&Body, &Signature)> {
        let (body, signature) = self.rows.get(index).ok_or("unknown transfer")?;
        Ok((body, signature))
    }
}
