//! P71.3. OpenSSL 3.5.9 generated the DER and raw-key digests independently.

use super::{Error, KeySlot, Pin, Range, Scheme};
use crate::{
    poly::MlDsa::Dsa65,
    slh::{Shape::S128, SlhDsa},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, Sample, samples, transfer},
    },
    verification::{Action, State},
};

const ML: Scheme = Scheme::Ml(Dsa65);
const SLH: Scheme = Scheme::Slh(SlhDsa::Shake(S128));
pub(crate) const ML_PINS: [&str; 2] = [
    "f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b",
    "88d7d20227529c88b9658a34e879254a02736a37819b75decffa098f44ac2cdd",
];
pub(crate) const SLH_PINS: [&str; 2] = [
    "bc483520c2213e9ad10c84f946b2625d02fc80b1af18969c35a6ebc30e4e3a46",
    "4b62023da048a734f1950b53531cf79ed99c0e451987e9da60a805c6ae724247",
];
const ML_RAW_A: &str = "962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777";
const SLH_RAW_A: &str = "9f045739d5031ade7d8e9fda846ec240a1d39fda47e6c7fff516a74edc057dfd";
const RELABELED_A: &str = "e67633aa01f3f1d9083b6ecd09a8f50a4d6474136e344903ac23055e0e9914b2";

fn pin(generation: u64, valid: Range<u64>, digest: [u8; 32]) -> Pin {
    Pin {
        generation,
        valid,
        digest,
    }
}

fn encoded<const N: usize>(scheme: Scheme, raw: &[u8]) -> [u8; N] {
    let mut der = [0; N];
    assert_eq!(scheme.encode_spki(raw, &mut der), Some(()));
    der
}

fn rotation<const N: usize, const K: usize, const S: usize>(
    scheme: Scheme,
    [a, b]: &[Sample<K, S>; 2],
    [first, second]: [&str; 2],
    raw: &str,
) -> Result<(), &'static str> {
    let old = encoded::<N>(scheme, &a.key);
    let new = encoded::<N>(scheme, &b.key);
    let first = decode_hex(first)?;
    let second = decode_hex(second)?;
    let raw = decode_hex(raw)?;
    let body = transfer();
    let mut history = [None; 8];
    let mut slot = KeySlot::from_spki(scheme, CONTEXT, pin(4, 10..30, first), &old)
        .map_err(|_| "rejected the pinned first key")?;
    assert!(core::ptr::eq(
        slot.configuration().1.bytes,
        old.last_chunk::<K>().ok_or("short SPKI")?.as_slice()
    ));
    assert!(slot.verify(10, CONTEXT, &body, &a.signature).is_ok());
    assert_eq!(
        slot.verify(11, CONTEXT, &body, &b.signature).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(slot.change(4, Action::Revoke), Ok(()));
    assert_eq!(
        slot.rotate_spki(20, 4, pin(5, 20..40, second), &new, &mut history),
        Ok(())
    );
    let mut expected = [None; 8];
    expected[0] = Some(raw);
    assert_eq!(history, expected);
    assert!(core::ptr::eq(
        slot.configuration().1.bytes,
        new.last_chunk::<K>().ok_or("short SPKI")?.as_slice()
    ));
    assert_eq!(
        slot.verify(20, b"QGX/TX/v2", &body, &b.signature).err(),
        Some(Error::Purpose)
    );
    assert_eq!(
        slot.verify(20, CONTEXT, &body, &a.signature).err(),
        Some(Error::InvalidSignature)
    );
    // A fresh trust record cannot reintroduce a retired key.
    assert_eq!(
        slot.rotate_spki(21, 5, pin(6, 21..41, first), &old, &mut history),
        Err(Error::Retired)
    );
    assert_eq!(history, expected);
    assert_eq!(slot.configuration().1.generation, 5);
    let verified = slot
        .verify(21, CONTEXT, &body, &b.signature)
        .map_err(|_| "rejected the pinned second key")?;
    assert!(core::ptr::eq(verified.message(), body.as_slice()));
    assert_eq!(
        slot.verify(40, CONTEXT, &body, &b.signature).err(),
        Some(Error::Expired)
    );
    Ok(())
}

#[test]
fn ml_pinned_rotation() -> Result<(), &'static str> {
    let pair = samples::<1952, 3309>(1, "ML-DSA-65")?;
    rotation::<1974, _, _>(ML, &pair, ML_PINS, ML_RAW_A)
}

#[test]
fn slh_pinned_rotation() -> Result<(), &'static str> {
    let pair = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    rotation::<50, _, _>(SLH, &pair, SLH_PINS, SLH_RAW_A)
}

#[test]
fn strict_scheme_and_der() -> Result<(), &'static str> {
    let [a, b] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let first = decode_hex(SLH_PINS[0])?;
    let der = encoded::<50>(SLH, &a.key);
    let other = encoded::<50>(SLH, &b.key);
    let sha2 = Scheme::Slh(SlhDsa::Sha2(S128));
    let relabeled = encoded::<50>(sha2, &a.key);
    let sha2_digest = decode_hex(RELABELED_A)?;
    let extra_digest =
        decode_hex("6ad2c4666c897e7bbe3fb2fb46357dcafe4802e201cfe1ec4b985556c66a0855")?;
    let mut extra = [0; 51];
    extra[..50].copy_from_slice(&der);
    // Both test pins match the exact bytes. Only the relabeled key has
    // valid DER, and the SHAKE signature does not verify under SHA2.
    assert_eq!(crate::sha3::sha3_256(&extra), extra_digest);
    let mut alternate = KeySlot::from_spki(sha2, CONTEXT, pin(4, 10..30, sha2_digest), &relabeled)
        .map_err(|_| "incorrect alternate OID fixture")?;
    assert_eq!(
        alternate
            .verify(10, CONTEXT, &transfer(), &a.signature)
            .err(),
        Some(Error::InvalidSignature)
    );
    let mut changed = first;
    changed[31] ^= 1;
    for (scheme, input, digest) in [
        (SLH, der.as_slice(), changed),
        (SLH, &der, decode_hex(SLH_RAW_A)?),
        (SLH, &other, first),
        (SLH, &extra, extra_digest),
        (ML, &der, first),
        (sha2, &der, first),
        (sha2, &relabeled, first),
        (SLH, &relabeled, sha2_digest),
    ] {
        assert_eq!(
            KeySlot::from_spki(scheme, CONTEXT, pin(4, 10..30, digest), input).err(),
            Some(Error::PublicKey)
        );
    }
    for (purpose, config, reason) in [
        (&[][..], pin(4, 10..30, first), Error::Purpose),
        (CONTEXT, pin(0, 10..30, first), Error::Generation),
        (CONTEXT, pin(4, 30..30, first), Error::Window),
    ] {
        assert_eq!(
            KeySlot::from_spki(SLH, purpose, config, &der).err(),
            Some(reason)
        );
    }
    Ok(())
}

#[test]
fn rejection_preserves_slot_and_clock_floor() -> Result<(), &'static str> {
    let [a, b] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let first = decode_hex(SLH_PINS[0])?;
    let second = decode_hex(SLH_PINS[1])?;
    let old = encoded::<50>(SLH, &a.key);
    let new = encoded::<50>(SLH, &b.key);
    let relabeled = encoded::<50>(Scheme::Slh(SlhDsa::Sha2(S128)), &a.key);
    let wrong_scheme = pin(5, 20..40, decode_hex(RELABELED_A)?);
    let mut slot = KeySlot::from_spki(SLH, CONTEXT, pin(4, 10..30, first), &old)
        .map_err(|_| "rejected the pinned first key")?;
    assert_eq!(slot.change(4, Action::Suspend), Ok(()));
    let next = || pin(5, 20..40, second);
    let mut history = [None; 8];
    for (now, expected, config, input, reason) in [
        (19, 4, next(), &new[..], Error::NotYetValid),
        (20, 4, next(), &new[..49], Error::PublicKey),
        (21, 4, next(), &old, Error::PublicKey),
        (21, 4, wrong_scheme, &relabeled, Error::PublicKey),
        (20, 4, next(), &[], Error::ClockRollback),
        (21, 3, next(), &new, Error::Generation),
        (21, 4, pin(4, 20..40, second), &new, Error::Generation),
        (21, 4, pin(5, 20..20, second), &new, Error::Window),
        (21, 4, pin(5, 10..21, second), &new, Error::Expired),
        (21, 4, pin(5, 20..40, first), &old, Error::SameKey),
    ] {
        let floor = slot.status().1.max(now);
        assert_eq!(
            slot.rotate_spki(now, expected, config, input, &mut history),
            Err(reason)
        );
        assert!(matches!(slot.status().0, State::Suspended));
        assert_eq!(slot.status().1, floor);
        let (_, key) = slot.configuration();
        assert_eq!(key.generation, 4);
        assert_eq!(key.valid, 10..30);
        assert_eq!(key.bytes, a.key);
        assert_eq!(history, [None; 8]);
    }
    let full = [0, 1, 2, 3, 4, 5, 6, 7].map(|value| Some([value; 32]));
    history = full;
    assert_eq!(
        slot.rotate_spki(22, 4, next(), &new, &mut history),
        Err(Error::HistoryFull)
    );
    assert_eq!(history, full);
    assert!(matches!(slot.status(), (State::Suspended, 22)));
    assert_eq!(slot.change(4, Action::Resume), Ok(()));
    assert!(slot.verify(22, CONTEXT, &transfer(), &a.signature).is_ok());
    Ok(())
}
