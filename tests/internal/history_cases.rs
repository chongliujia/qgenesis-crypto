//! H74. Keep syntax, key ownership and the signed message separate.

extern crate std;

use super::history_vectors::{Corpus, PIN};
use crate::{
    poly::MlDsa::Dsa65,
    sha3::sha3_256,
    verification::{Error, KeySlot, Scheme, pin::Pin},
};

type Check = Result<(), &'static str>;
const CONTEXT: &[u8] = b"QGX/TX/v1";

#[test]
fn pinned_corpus_and_crossed_signatures() -> Check {
    let corpus = Corpus::load()?;
    let scheme = Scheme::Ml(Dsa65);
    let pin = || Pin {
        generation: 1,
        valid: 10..30,
        digest: PIN,
    };
    let mut slot =
        KeySlot::from_spki(scheme, CONTEXT, pin(), &corpus.der).map_err(|_| "pin mismatch")?;
    let mut other =
        KeySlot::from_spki(scheme, b"QGX/TX/v2", pin(), &corpus.der).map_err(|_| "second slot")?;
    for i in 0..7 {
        let (body, signature) = corpus.item(i)?;
        let valid = slot
            .verify(10, CONTEXT, body, signature)
            .map_err(|_| "valid signature")?;
        assert_eq!(valid.message(), body);
        assert_eq!(
            other.verify(10, b"QGX/TX/v2", body, signature).err(),
            Some(Error::InvalidSignature)
        );
        for j in 0..7 {
            if i != j {
                let (_, swapped) = corpus.item(j)?;
                assert_eq!(
                    slot.verify(10, CONTEXT, body, swapped).err(),
                    Some(Error::InvalidSignature),
                    "body {i}, signature {j}"
                );
            }
        }
    }
    assert_eq!(sha3_256(&corpus.der), PIN);
    let mut changed = corpus.der;
    changed[22] ^= 1;
    assert!(scheme.decode_spki(&changed).is_some());
    assert_eq!(
        KeySlot::from_spki(scheme, CONTEXT, pin(), &changed).err(),
        Some(Error::PublicKey)
    );
    assert!(corpus.item(7).is_err());
    Ok(())
}

#[test]
fn strict_public_samples() -> Check {
    let input = include_str!("../vectors/transfer-history.txt");
    let bad = |bytes: &[u8]| -> Check {
        let text = core::str::from_utf8(bytes).map_err(|_| "expected ASCII")?;
        assert!(Corpus::parse(text).is_err());
        Ok(())
    };
    let bytes = input.as_bytes();
    bad(bytes.split_at(bytes.len() - 1).0)?;
    let mut long = bytes.to_vec();
    long.push(b'\n');
    bad(&long)?;
    let mut offset = 0;
    for (index, line) in input.split_inclusive('\n').enumerate() {
        let changed = |at: usize, value: u8| -> Check {
            let mut broken = bytes.to_vec();
            let place = broken.get_mut(offset + at).ok_or("sample offset")?;
            assert_ne!(*place, value);
            *place = value;
            bad(&broken)
        };
        changed(line.len() - 1, b'\r')?;
        if index == 0 {
            changed(0, b'4')?;
            changed(6, b'B')?;
        } else {
            let separator = line.find(' ').ok_or("missing body")?;
            changed(0, b'_')?;
            changed(separator, b'\t')?;
            changed(separator + 1, b'1')?;
            changed(separator + 229, b'0')?;
            changed(line.len() - 2, b'G')?;
        }
        offset += line.len();
    }
    let mut lines: std::vec::Vec<_> = input.split_inclusive('\n').collect();
    lines.swap(2, 3);
    bad(lines.concat().as_bytes())?;
    Ok(())
}
