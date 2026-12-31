//! T105. Public T73 payloads can share an input slice with the next frame.

use super::{
    super::Progress::{self, Complete, Pending},
    ANSWERS, Aborted, Action, CONTEXT, Check, Length, ML, Ml, Policy, Scheme, Slh, Verification,
    Verifier, decode_hex, ml_fixture, registration, samples, signed_body, signer, transfer, vec,
};
use crate::{
    poly::MlDsa::{Dsa44, Dsa87},
    slh::{Shape::*, SlhDsa::*},
};

// The caller can advance in the original buffer without locating a delimiter.
fn suffix<'a>(progress: &Progress<'a>, expected: &[u8]) -> Check<&'a [u8]> {
    let &Complete(rest) = progress else {
        return Err("missing record boundary");
    };
    assert_eq!(rest, expected);
    assert!(core::ptr::eq(rest, expected));
    Ok(rest)
}

fn consume<const K: usize, const S: usize>(row: usize, name: &str, scheme: Scheme) -> Check {
    let [sample, _] = samples::<K, S>(row, name)?;
    let (pin, seal) = *ANSWERS.get(row).ok_or("answer")?;
    let mut der = vec![0; scheme.spki_len()];
    scheme.encode_spki(&sample.key, &mut der).ok_or("DER")?;
    let mut live = Verifier::new(registration(scheme, &der, pin)?).map_err(|_| "pin")?;
    let mut bytes = signed_body(&sample.signature);
    // One ML-DSA-65 header and the start of its message, regardless of S.
    bytes.extend([0, 0, 0x0d, 0x5f, 1, 0]);
    let mut work = vec![0xa5; 114 + S + 6];
    let mut part = live
        .begin_attached(10, CONTEXT, 114, &mut work)
        .map_err(|_| "begin")?;
    let (head, rest) = bytes.split_at(113);
    let Pending(left) = part.feed(head).map_err(|_| "prefix")? else {
        return Err("early completion");
    };
    assert_eq!(left.get(), 1 + S);
    suffix(
        &part.feed(rest).map_err(|_| "coalesced")?,
        bytes.split_at(114 + S).1,
    )?;
    let record = part.finish(&mut live, 14).map_err(|_| "finish")?;
    assert_eq!(record.message(), transfer());
    assert_eq!(record.signature(), sample.signature);
    assert_eq!(record.seal(), decode_hex(seal)?);
    assert_eq!(work.split_at(114 + S).1, [0xa5; 6]);
    Ok(())
}

#[test]
fn all_schemes() -> Check {
    consume::<1312, 2420>(0, "ML-DSA-44", Ml(Dsa44))?;
    consume::<1952, 3309>(1, "ML-DSA-65", ML)?;
    consume::<2592, 4627>(2, "ML-DSA-87", Ml(Dsa87))?;
    consume::<32, 7856>(3, "SLH-DSA-SHA2-128s", Slh(Sha2(S128)))?;
    consume::<32, 17088>(4, "SLH-DSA-SHA2-128f", Slh(Sha2(F128)))?;
    consume::<48, 16224>(5, "SLH-DSA-SHA2-192s", Slh(Sha2(S192)))?;
    consume::<48, 35664>(6, "SLH-DSA-SHA2-192f", Slh(Sha2(F192)))?;
    consume::<64, 29792>(7, "SLH-DSA-SHA2-256s", Slh(Sha2(S256)))?;
    consume::<64, 49856>(8, "SLH-DSA-SHA2-256f", Slh(Sha2(F256)))?;
    consume::<32, 7856>(9, "SLH-DSA-SHAKE-128s", Slh(Shake(S128)))?;
    consume::<32, 17088>(10, "SLH-DSA-SHAKE-128f", Slh(Shake(F128)))?;
    consume::<48, 16224>(11, "SLH-DSA-SHAKE-192s", Slh(Shake(S192)))?;
    consume::<48, 35664>(12, "SLH-DSA-SHAKE-192f", Slh(Shake(F192)))?;
    consume::<64, 29792>(13, "SLH-DSA-SHAKE-256s", Slh(Shake(S256)))?;
    consume::<64, 49856>(14, "SLH-DSA-SHAKE-256f", Slh(Shake(F256)))
}

#[test]
fn every_split() -> Check {
    let (der, mut bytes) = ml_fixture()?;
    let mut live = signer(&der)?;
    bytes.push(0xfe);
    let (data, next) = bytes.split_at(3423);
    let mut work = [0; 3424];
    // Compare copies directly at every offset. No signature computation here.
    for offset in 0..=3423 {
        work.fill(0x5a);
        let mut part = live
            .begin_attached(14, CONTEXT, 114, &mut work)
            .map_err(|_| "begin")?;
        let (first, second) = bytes.split_at(offset);
        let status = part.feed(first).map_err(|_| "first")?;
        if offset < 3423 {
            let Pending(left) = status else {
                return Err("premature end");
            };
            assert_eq!(left.get(), 3423 - offset);
            assert_eq!(part.feed(&[]), Ok(Pending(left)));
        } else {
            suffix(&status, first.split_at(3423).1)?;
        }
        suffix(&part.feed(second).map_err(|_| "second")?, next)?;
        assert_eq!(part.remaining(), Ok(0));
        assert_eq!(part.feed(&[]), Ok(Complete(&[])));
        suffix(&part.feed(&bytes).map_err(|_| "full")?, &bytes)?;
        assert_eq!(work.split_at(3423), (data, [0x5a].as_slice()));
    }
    Ok(())
}

#[test]
fn empty_and_coalesced() -> Check {
    // D80 empty document followed immediately by T103's signed F01. A trusted
    // caller selects two different registrations and knows both body lengths.
    let (key, signature) = include_str!("../../vectors/document-signatures.txt")
        .lines()
        .nth(4)
        .and_then(|line| line.strip_prefix("ML-DSA-65 empty "))
        .and_then(|fields| fields.split_once(' '))
        .ok_or("empty file")?;
    let der = decode_hex::<1974>(key)?;
    let signature = decode_hex::<3309>(signature)?;
    let mut config = registration(
        ML,
        &der,
        "344a367e16f939a2553d83b89d4a3cacb0712d1dd5ce08df872377d1a8a364d2",
    )?;
    config.purpose = b"QGX/FILE/v1";
    let mut file = Verifier::new(config).map_err(|_| "file signer")?;
    let (key, data) = ml_fixture()?;
    let mut payment = signer(&key)?;
    let mut bytes = signature.to_vec();
    bytes.extend_from_slice(&data);
    let mut work = [0; 3423];
    let mut first = file
        .begin_attached(10, b"QGX/FILE/v1", 0, &mut work)
        .map_err(|_| "empty")?;
    let rest = suffix(
        &first.feed(&bytes).map_err(|_| "file")?,
        bytes.split_at(3309).1,
    )?;
    let accepted = first.finish(&mut file, 11).map_err(|_| "file signature")?;
    assert!(accepted.message().is_empty());
    assert_eq!(accepted.signature(), signature);
    let mut second = payment
        .begin_attached(12, CONTEXT, 114, &mut work)
        .map_err(|_| "payment")?;
    assert_eq!(second.feed(rest), Ok(Complete(&[])));
    bytes.fill(0);
    let record = second
        .finish(&mut payment, 14)
        .map_err(|_| "payment signature")?;
    assert_eq!(record.message(), transfer());
    assert_eq!(record.signature(), data.split_at(114).1);
    Ok(())
}

#[test]
fn abort_and_reauthorize() -> Check {
    let (der, mut bytes) = ml_fixture()?;
    let mut live = signer(&der)?;
    let mut work = [0x5a; 3423];
    bytes.push(0);
    let (prefix, tail) = bytes.split_at(3422);
    let mut part = live
        .begin_attached(10, CONTEXT, 114, &mut work)
        .map_err(|_| "begin")?;
    assert_eq!(part.feed(prefix), Ok(Pending(core::num::NonZeroUsize::MIN)));
    assert_eq!(part.update(tail), Err(Length));
    assert_eq!(part.feed(&[]), Err(Aborted));
    assert_eq!(part.feed(tail), Err(Aborted));
    assert_eq!(part.finish(&mut live, 11).err(), Some(Aborted));
    assert_eq!(work.split_at(3422), (prefix, [0x5a].as_slice()));

    let mut part = live
        .begin_attached(12, CONTEXT, 114, &mut work)
        .map_err(|_| "begin")?;
    assert_eq!(part.update(prefix), Ok(()));
    assert_eq!(live.change(13, 7, 8, 4, Action::Suspend), Ok(()));
    assert_eq!(live.change(14, 8, 9, 4, Action::Resume), Ok(()));
    suffix(
        &part.feed(tail).map_err(|_| "last byte")?,
        bytes.split_at(3423).1,
    )?;
    assert_eq!(
        part.finish(&mut live, 15).err(),
        Some(Verification(Policy::Revision))
    );

    *bytes.get_mut(3422).ok_or("signature")? ^= 1;
    let mut part = live
        .begin_attached(16, CONTEXT, 114, &mut work)
        .map_err(|_| "begin")?;
    assert_eq!(part.feed(&bytes), Ok(Complete(&[0])));
    assert_eq!(
        part.finish(&mut live, 17).err(),
        Some(Verification(Policy::InvalidSignature))
    );
    Ok(())
}
