//! D80. Independently generated files and detached signatures. No file I/O.

use super::{Accepted, Document, Error, KeySlot, Pending, Scheme};
use crate::{
    poly::MlDsa::Dsa65,
    slh::{
        Shape::{S128, S192},
        SlhDsa::{Sha2, Shake},
    },
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{Action, Key, pin::Pin},
};

const VECTORS: &str = include_str!("../vectors/document-signatures.txt");
const PURPOSE: &[u8] = b"QGX/FILE/v1";
const SIZE: u64 = 1_048_583;
const ID: &str = "d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6";
const EMPTY: &str = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
type Check = Result<(), &'static str>;

fn record<const D: usize, const S: usize>(
    index: usize,
    label: &str,
    source: &str,
) -> Result<([u8; D], [u8; S]), &'static str> {
    let mut line = VECTORS.lines().nth(index).ok_or("sample")?.split(' ');
    assert_eq!(line.next(), Some(label));
    assert_eq!(line.next(), Some(source));
    let der = decode_hex(line.next().ok_or("DER")?)?;
    let signature = decode_hex(line.next().ok_or("signature")?)?;
    assert_eq!(line.next(), None);
    Ok((der, signature))
}

// Generate bytes by index. The external sample instead packed the entire list
// of u32 values before appending three bytes. Chunks can split a word.
fn feed(stream: &mut Document<'_, '_>, width: usize, changed: bool) -> Check {
    let mut storage = [0; 4093];
    let mut offset = 0;
    let total = usize::try_from(SIZE).map_err(|_| "host size")?;
    while offset < total {
        let chunk = storage
            .get_mut(..width.min(total - offset))
            .ok_or("buffer")?;
        for (i, b) in chunk.iter_mut().enumerate() {
            let position = offset + i;
            *b = match position {
                1_048_580 => 0,
                1_048_581 => 0xe2,
                1_048_582 => 0xff,
                _ => u8::try_from(((position / 4) >> (8 * (position % 4))) & 255)
                    .map_err(|_| "word")?,
            };
            if changed && position == 1_048_582 {
                *b ^= 1;
            }
        }
        stream.update(chunk).map_err(|_| "update")?;
        stream.update(&[]).map_err(|_| "empty update")?;
        offset += chunk.len();
        chunk.fill(0xa5);
    }
    Ok(())
}

fn long<const D: usize, const S: usize>(
    scheme: Scheme,
    index: usize,
    label: &str,
    pin: &str,
    width: usize,
) -> Check {
    let (der, signature) = record::<D, S>(index, label, "message")?;
    let trusted = Pin {
        generation: 4,
        valid: 10..30,
        digest: decode_hex(pin)?,
    };
    let mut slot =
        KeySlot::from_spki(scheme, PURPOSE, trusted, &der).map_err(|_| "trusted file key")?;
    let mut stream = slot
        .begin_document(10, PURPOSE, &signature, SIZE, SIZE)
        .map_err(|_| "begin")?;
    feed(&mut stream, width, false)?;
    let pending = stream.finish().map_err(|_| "detached verification")?;
    let accepted = pending.accept(&mut slot, 29).map_err(|_| "accept")?;
    assert_eq!(accepted.length(), SIZE);
    assert_eq!(accepted.generation(), 4);
    assert_eq!(*accepted.digest(), decode_hex::<32>(ID)?);
    let mut wrong = slot
        .begin_document(29, PURPOSE, &signature, SIZE, SIZE)
        .map_err(|_| "begin")?;
    feed(&mut wrong, 137, true)?;
    assert_eq!(wrong.finish().err(), Some(Error::InvalidSignature));
    // Authorize v2 locally so verification must check the signed context.
    let (_, key) = slot.configuration();
    let other = b"QGX/FILE/v2";
    let mut different = new_slot(scheme, key.bytes, other)?;
    let mut changed = different
        .begin_document(29, other, &signature, SIZE, SIZE)
        .map_err(|_| "alternate context")?;
    feed(&mut changed, 4093, false)?;
    assert_eq!(changed.finish().err(), Some(Error::InvalidSignature));
    Ok(())
}

#[test]
fn independent_long_documents() -> Check {
    assert_eq!(VECTORS.len(), 85_459);
    assert!(VECTORS.ends_with('\n'));
    assert_eq!(VECTORS.lines().count(), 5);
    long::<1974, 3309>(
        Scheme::Ml(Dsa65),
        0,
        "ML-DSA-65",
        "76fb468d2aa578a7f502a3adc0a703526416df681d82d5badf7472246a604552",
        4093,
    )?;
    long::<50, 7856>(
        Scheme::Slh(Sha2(S128)),
        1,
        "SLH-DSA-SHA2-128s",
        "cc737c57f545373e087222c7dbd02d786afa9edbc55b819beb6ced7946649f47",
        63,
    )?;
    long::<66, 16224>(
        Scheme::Slh(Sha2(S192)),
        2,
        "SLH-DSA-SHA2-192s",
        "709aee7b685bf12718483f52daadc26958815cf922cd627f67a4410ebb10fd75",
        129,
    )?;
    long::<50, 7856>(
        Scheme::Slh(Shake(S128)),
        3,
        "SLH-DSA-SHAKE-128s",
        "4c74269068e528c920134cf32cf315054a2640e5b898e14b3eff6461ce3c5e96",
        135,
    )
}

#[test]
fn empty_and_irrecoverable_lengths() -> Check {
    let (der, mut sig) = record::<1974, 3309>(4, "ML-DSA-65", "empty")?;
    let trusted = Pin {
        generation: 1,
        valid: 10..30,
        digest: decode_hex("344a367e16f939a2553d83b89d4a3cacb0712d1dd5ce08df872377d1a8a364d2")?,
    };
    let mut slot =
        KeySlot::from_spki(Scheme::Ml(Dsa65), PURPOSE, trusted, &der).map_err(|_| "pin")?;
    assert_eq!(
        slot.begin_document(10, PURPOSE, &sig, 1, 0).err(),
        Some(Error::DocumentLimit)
    );
    assert_eq!(
        slot.begin_document(11, PURPOSE, &[], 0, 0).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(
        slot.begin_document(10, PURPOSE, &sig, 0, 0).err(),
        Some(Error::ClockRollback)
    );
    let mut bad = slot
        .begin_document(11, PURPOSE, &sig, 0, 0)
        .map_err(|_| "begin")?;
    assert_eq!(bad.update(&[0]), Err(Error::DocumentLength));
    assert_eq!(bad.update(&[]), Err(Error::DocumentAborted));
    assert_eq!(bad.finish().err(), Some(Error::DocumentAborted));
    let short = slot
        .begin_document(12, PURPOSE, &sig, 1, 1)
        .map_err(|_| "begin")?;
    assert_eq!(short.finish().err(), Some(Error::DocumentLength));
    let mut added = slot
        .begin_document(12, PURPOSE, &sig, 1, 1)
        .map_err(|_| "added")?;
    added.update(&[0]).map_err(|_| "extra byte")?;
    assert_eq!(added.finish().err(), Some(Error::InvalidSignature));
    let (_, key) = slot.configuration();
    let other = b"QGX/FILE/v2";
    let mut different = new_slot(Scheme::Ml(Dsa65), key.bytes, other)?;
    let changed = different
        .begin_document(12, other, &sig, 0, 0)
        .map_err(|_| "alternate context")?;
    assert_eq!(changed.finish().err(), Some(Error::InvalidSignature));
    let mut empty = slot
        .begin_document(13, PURPOSE, &sig, 0, 0)
        .map_err(|_| "begin")?;
    empty.update(&[]).map_err(|_| "empty fragment")?;
    let pending = empty.finish().map_err(|_| "empty signature")?;
    sig.fill(0);
    let receipt = pending.accept(&mut slot, 14).map_err(|_| "current")?;
    assert_eq!(receipt.length(), 0);
    assert_eq!(*receipt.digest(), decode_hex::<32>(EMPTY)?);
    Ok(())
}

fn new_slot<'k>(
    scheme: Scheme,
    bytes: &'k [u8],
    purpose: &'k [u8],
) -> Result<KeySlot<'k>, &'static str> {
    KeySlot::new(
        scheme,
        purpose,
        Key {
            bytes,
            generation: 4,
            valid: 10..30,
        },
    )
    .map_err(|_| "initial slot")
}

fn pending<'k>(slot: &mut KeySlot<'k>, sig: &[u8]) -> Result<Pending<'k>, &'static str> {
    let mut s = slot
        .begin_document(12, CONTEXT, sig, 114, 114)
        .map_err(|_| "start")?;
    for part in transfer().chunks(17) {
        s.update(part).map_err(|_| "update")?;
    }
    s.finish().map_err(|_| "finish")
}

#[test]
fn resume_and_excess_after_complete_message() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut slot = new_slot(Scheme::Ml(Dsa65), &a.key, CONTEXT)?;
    let body = transfer();
    let mut first = slot
        .begin_document(10, CONTEXT, &a.signature, 114, 114)
        .map_err(|_| "start")?;
    first.update(&body).map_err(|_| "complete")?;
    assert_eq!(first.update(&[0]), Err(Error::DocumentLength));
    assert_eq!(first.update(&[]), Err(Error::DocumentAborted));
    assert_eq!(first.finish().err(), Some(Error::DocumentAborted));
    let result = pending(&mut slot, &a.signature)?;
    assert_eq!(slot.change(4, Action::Suspend), Ok(()));
    assert_eq!(slot.change(4, Action::Resume), Ok(()));
    let receipt = result.accept(&mut slot, 12).map_err(|_| "resumed")?;
    assert_eq!(receipt.length(), 114);
    assert_eq!(receipt.generation(), 4);
    Ok(())
}

#[test]
fn recheck_after_rotation_and_expiry() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let fresh = || new_slot(Scheme::Ml(Dsa65), &a.key, CONTEXT);
    let mut slot = fresh()?;
    let mut partial = slot
        .begin_document(12, CONTEXT, &a.signature, 114, 114)
        .map_err(|_| "start")?;
    let body = transfer();
    partial.update(&body[..57]).map_err(|_| "prefix")?;
    assert_eq!(
        slot.rotate(
            20,
            4,
            Key {
                bytes: &b.key,
                generation: 5,
                valid: 20..40
            }
        ),
        Ok(())
    );
    partial.update(&body[57..]).map_err(|_| "suffix")?;
    let prior = partial.finish().map_err(|_| "original signature")?;
    assert_eq!(prior.accept(&mut slot, 21).err(), Some(Error::Generation));
    assert_eq!(slot.status().1, 21);

    for (action, expected) in [
        (Action::Suspend, Error::Suspended),
        (Action::Revoke, Error::Revoked),
    ] {
        let mut current = fresh()?;
        let finished = pending(&mut current, &a.signature)?;
        assert_eq!(current.change(4, action), Ok(()));
        assert_eq!(finished.accept(&mut current, 15).err(), Some(expected));
        assert_eq!(current.status().1, 15);
    }
    for (now, expected) in [(11, Error::ClockRollback), (30, Error::Expired)] {
        let mut current = fresh()?;
        let finished = pending(&mut current, &a.signature)?;
        assert_eq!(finished.accept(&mut current, now).err(), Some(expected));
        assert_eq!(current.status().1, now.max(12));
    }
    Ok(())
}

#[test]
fn reject_cross_registration() -> Check {
    let [a, b] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let algorithm = Scheme::Slh(Shake(S128));
    let fresh = || new_slot(algorithm, &a.key, CONTEXT);
    let mut another_window = fresh()?;
    another_window.key.valid.end = 31;
    for (mut other, now, expected) in [
        (
            new_slot(algorithm, &b.key, CONTEXT)?,
            20,
            Error::Registration,
        ),
        (
            new_slot(Scheme::Slh(Sha2(S128)), &a.key, CONTEXT)?,
            20,
            Error::Registration,
        ),
        (
            new_slot(algorithm, &a.key, b"QGX/FILE/v1")?,
            20,
            Error::Purpose,
        ),
        (another_window, 20, Error::Registration),
        (fresh()?, 11, Error::ClockRollback),
    ] {
        let finished = pending(&mut fresh()?, &a.signature)?;
        assert_eq!(finished.accept(&mut other, now).err(), Some(expected));
    }
    Ok(())
}

#[test]
fn fixed_state_and_sha256_limit() -> Check {
    use core::mem::size_of;
    assert!(size_of::<Document<'static, 'static>>() <= 1024);
    assert!(size_of::<Pending<'static>>() <= 192);
    assert!(size_of::<Accepted<'static, 'static>>() <= 64);
    let [a, _] = samples::<32, 7856>(3, "SLH-DSA-SHA2-128s")?;
    let ctx = [0x55; 255];
    let mut slot = new_slot(Scheme::Slh(Sha2(S128)), &a.key, &ctx)?;
    let max = u64::MAX / 8 - (48 + 2 + 255);
    assert_eq!(
        slot.begin_document(10, &ctx, &a.signature, max + 1, u64::MAX)
            .err(),
        Some(Error::DocumentLimit)
    );
    assert!(
        slot.begin_document(11, &ctx, &a.signature, max, max)
            .is_ok()
    );
    Ok(())
}
