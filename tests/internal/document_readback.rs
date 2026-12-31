//! R81. Independent public signatures, fresh readback buffers and late policy.

use super::{Confirmed, Error, KeySlot, Readback};
use crate::{
    poly::MlDsa::Dsa65,
    slh::{Shape::S128, SlhDsa::Shake},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{Action, Key, Scheme, pin::Pin},
};

type Check<T = ()> = Result<T, &'static str>;
const F01: &str = "591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c";

fn registered(scheme: Scheme, key: &[u8]) -> Check<KeySlot<'_>> {
    KeySlot::new(
        scheme,
        CONTEXT,
        Key {
            bytes: key,
            generation: 4,
            valid: 10..30,
        },
    )
    .map_err(|_| "registration")
}

fn start<'key>(slot: &mut KeySlot<'key>, sig: &[u8]) -> Check<Readback<'key>> {
    let mut stream = slot
        .begin_document(12, CONTEXT, sig, 114, 114)
        .map_err(|_| "begin")?;
    for part in transfer().chunks(13) {
        stream.update(part).map_err(|_| "part")?;
    }
    Ok(stream.finish().map_err(|_| "signature")?.readback())
}

#[test]
fn public_readback() -> Check {
    assert!(core::mem::size_of::<Readback<'static>>() <= 448);
    assert!(core::mem::size_of::<Confirmed<'static>>() <= 192);
    let [mut sample, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let mut slot = registered(Scheme::Slh(Shake(S128)), &sample.key)?;
    let mut check = start(&mut slot, &sample.signature)?;
    sample.signature.fill(0);
    let mut buf = [0; 17];
    for part in transfer().chunks(buf.len()) {
        let next = buf.get_mut(..part.len()).ok_or("buffer")?;
        next.copy_from_slice(part);
        assert_eq!(check.update(next), Ok(()));
        next.fill(0xa5);
        assert_eq!(check.update(&[]), Ok(()));
    }
    let matched = check.finish().map_err(|_| "copy")?;
    assert_eq!(slot.status().1, 12);
    let accepted = matched.accept(&mut slot, 29).map_err(|_| "policy")?;
    assert_eq!(*accepted.digest(), decode_hex::<32>(F01)?);
    assert_eq!(accepted.generation(), 4);
    assert_eq!(accepted.length(), 114);
    Ok(())
}

#[test]
fn empty_readback() -> Check {
    let purpose = b"QGX/FILE/v1";
    let mut row = include_str!("../vectors/document-signatures.txt")
        .lines()
        .nth(4)
        .ok_or("empty sample")?
        .split(' ');
    assert_eq!(row.next(), Some("ML-DSA-65"));
    assert_eq!(row.next(), Some("empty"));
    let der = decode_hex::<1974>(row.next().ok_or("key")?)?;
    let sig = decode_hex::<3309>(row.next().ok_or("signature")?)?;
    let pin = Pin {
        generation: 4,
        valid: 10..30,
        digest: decode_hex("344a367e16f939a2553d83b89d4a3cacb0712d1dd5ce08df872377d1a8a364d2")?,
    };
    let mut slot = KeySlot::from_spki(Scheme::Ml(Dsa65), purpose, pin, &der).map_err(|_| "pin")?;
    let mut check = || {
        slot.begin_document(12, purpose, &sig, 0, 0)
            .and_then(|doc| doc.finish())
            .map(|pending| pending.readback())
            .map_err(|_| "empty message")
    };
    let mut extra = check()?;
    assert_eq!(extra.update(&[0]), Err(Error::DocumentLength));
    assert_eq!(extra.finish().err(), Some(Error::DocumentAborted));
    let matched = check()?.finish().map_err(|_| "empty copy")?;
    let accepted = matched.accept(&mut slot, 12).map_err(|_| "current")?;
    assert_eq!(accepted.length(), 0);
    assert_eq!(
        *accepted.digest(),
        decode_hex::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")?
    );
    Ok(())
}

#[test]
fn incomplete_or_different() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut slot = registered(Scheme::Ml(Dsa65), &a.key)?;
    let mut check = || start(&mut slot, &a.signature);
    let original = transfer();
    let (prefix, last) = original.split_at(113);
    let mut short = check()?;
    assert_eq!(short.update(prefix), Ok(()));
    assert_eq!(short.finish().err(), Some(Error::DocumentLength));
    for partial in [prefix, original.as_slice()] {
        let mut extra = check()?;
        assert_eq!(extra.update(partial), Ok(()));
        assert_eq!(extra.update(&[0, 0]), Err(Error::DocumentLength));
        assert_eq!(extra.update(last), Err(Error::DocumentAborted));
        assert_eq!(extra.update(&[]), Err(Error::DocumentAborted));
        assert_eq!(extra.finish().err(), Some(Error::DocumentAborted));
    }
    for offset in [0, 57, 113] {
        let mut changed = original;
        *changed.get_mut(offset).ok_or("offset")? ^= 1;
        let mut other = check()?;
        assert_eq!(other.update(&changed), Ok(()));
        assert_eq!(other.finish().err(), Some(Error::SnapshotMismatch));
    }
    assert_eq!(slot.status().1, 12);
    Ok(())
}

#[test]
fn late_policy_check() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let fresh = || registered(Scheme::Ml(Dsa65), &a.key);
    let mut slot = fresh()?;
    let mut partial = start(&mut slot, &a.signature)?;
    let body = transfer();
    let (left, right) = body.split_at(57);
    assert_eq!(partial.update(left), Ok(()));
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
    assert_eq!(partial.update(right), Ok(()));
    let matching = partial.finish().map_err(|_| "copy")?;
    assert_eq!(
        matching.accept(&mut slot, 21).err(),
        Some(Error::Generation)
    );
    assert_eq!(slot.status().1, 21);
    for (action, now, expected) in [
        (Some(Action::Revoke), 22, Error::Revoked),
        (Some(Action::Suspend), 22, Error::Suspended),
        (None, 11, Error::ClockRollback),
        (None, 30, Error::Expired),
    ] {
        let mut current = fresh()?;
        let mut copy = start(&mut current, &a.signature)?;
        assert_eq!(copy.update(&body), Ok(()));
        let matching = copy.finish().map_err(|_| "copy")?;
        if let Some(change) = action {
            assert_eq!(current.change(4, change), Ok(()));
        }
        assert_eq!(matching.accept(&mut current, now).err(), Some(expected));
        assert_eq!(current.status().1, now.max(12));
    }
    Ok(())
}
