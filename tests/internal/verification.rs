//! K40 and K41. Only public fixtures and synthetic management events.

use super::*;
use crate::slh::Shape::S128;
use crate::tests::transfer_signatures::{CONTEXT, samples, transfer};
use Action::{Resume, Revoke, Suspend};

const ML: Scheme = Scheme::Ml(MlDsa::Dsa44);
const SLH: Scheme = Scheme::Slh(SlhDsa::Shake(S128));

fn key(bytes: &[u8], generation: u64, valid: Range<u64>) -> Key<'_> {
    Key {
        generation,
        bytes,
        valid,
    }
}

#[test]
fn configuration_boundaries() {
    // Each malformed input also violates the conditions checked after it.
    for purpose in [&[][..], &[1; 256]] {
        assert_eq!(
            KeySlot::new(ML, purpose, key(&[], 0, 0..0)).err(),
            Some(Error::Purpose)
        );
    }
    assert_eq!(
        KeySlot::new(ML, CONTEXT, key(&[], 0, 0..0)).err(),
        Some(Error::Generation)
    );
    for start in [2, 3] {
        assert_eq!(
            KeySlot::new(ML, CONTEXT, key(&[], 1, start..2)).err(),
            Some(Error::Window)
        );
    }
    for (scheme, bytes) in [
        (ML, &[0; 1311][..]),
        (ML, &[0; 1313]),
        (SLH, &[0; 31]),
        (SLH, &[0; 33]),
    ] {
        assert_eq!(
            KeySlot::new(scheme, CONTEXT, key(bytes, 1, 0..1)).err(),
            Some(Error::PublicKey)
        );
    }
    for purpose in [&[0][..], &[0; 255]] {
        assert!(KeySlot::new(SLH, purpose, key(&[1; 32], 1, 0..1)).is_ok());
    }
}

#[test]
fn trusted_time_and_purpose() -> Result<(), &'static str> {
    let [a, _] = samples::<1312, 2420>(0, "ML-DSA-44")?;
    let body = transfer();
    let mut slot = KeySlot::new(ML, CONTEXT, key(&a.key, 1, 10..20))
        .map_err(|_| "bad ML-DSA configuration")?;
    for (now, purpose, sig, reason) in [
        (9, &[][..], &[][..], Error::NotYetValid),
        (10, b"QGX/TX/v1\0", &a.signature, Error::Purpose),
        (10, b"QGX/TX/v", &[], Error::Purpose),
        (10, b"QGX/TX/v2", &a.signature, Error::Purpose),
    ] {
        assert_eq!(slot.verify(now, purpose, &body, sig).err(), Some(reason));
    }
    let verified = slot
        .verify(10, CONTEXT, &body, &a.signature)
        .map_err(|_| "inclusive start rejected")?;
    assert!(core::ptr::eq(verified.message(), body.as_slice()));
    for (now, reason) in [(15, Error::InvalidSignature), (14, Error::ClockRollback)] {
        assert_eq!(slot.verify(now, CONTEXT, &body, &[]).err(), Some(reason));
    }
    assert!(slot.verify(19, CONTEXT, &body, &a.signature).is_ok());
    assert_eq!(slot.verify(20, b"", &body, &[]).err(), Some(Error::Expired));
    assert_eq!(
        slot.verify(19, CONTEXT, &body, &a.signature).err(),
        Some(Error::ClockRollback)
    );
    Ok(())
}

#[test]
fn pinned_slh_algorithm() -> Result<(), &'static str> {
    let [a, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let body = transfer();
    // Both families accept the same raw lengths for this shape.
    for (scheme, purpose, expected) in [
        (SLH, CONTEXT, None),
        (
            Scheme::Slh(SlhDsa::Sha2(S128)),
            CONTEXT,
            Some(Error::InvalidSignature),
        ),
        (SLH, b"QGX/TX/v2", Some(Error::InvalidSignature)),
    ] {
        let mut slot = KeySlot::new(scheme, purpose, key(&a.key, 1, 0..1))
            .map_err(|_| "bad SLH-DSA configuration")?;
        assert_eq!(slot.verify(0, purpose, &body, &a.signature).err(), expected);
    }
    Ok(())
}

#[test]
fn management_transitions() -> Result<(), Error> {
    let mut slot = KeySlot::new(SLH, CONTEXT, key(&[1; 32], 3, 0..10))?;
    assert_eq!(slot.change(3, Resume), Err(Error::Transition));
    slot.change(3, Suspend)?;
    assert_eq!(slot.change(3, Suspend), Err(Error::Transition));
    assert_eq!(slot.change(2, Resume), Err(Error::Generation));
    assert_eq!(slot.verify(10, b"", &[], &[]).err(), Some(Error::Suspended));
    assert_eq!(
        slot.verify(9, b"", &[], &[]).err(),
        Some(Error::ClockRollback)
    );
    slot.change(3, Resume)?;
    assert_eq!(slot.verify(10, b"", &[], &[]).err(), Some(Error::Expired));
    slot.change(3, Revoke)?;
    slot.change(3, Revoke)?;
    assert_eq!(slot.change(2, Suspend), Err(Error::Generation));
    assert_eq!(slot.change(3, Suspend), Err(Error::Revoked));
    assert_eq!(slot.change(3, Resume), Err(Error::Revoked));
    assert_eq!(slot.verify(10, b"", &[], &[]).err(), Some(Error::Revoked));

    slot.rotate(10, 3, key(&[2; 32], 5, 10..20))?;
    for delayed in [Suspend, Resume, Revoke] {
        assert_eq!(slot.change(3, delayed), Err(Error::Generation));
    }
    slot.change(5, Suspend)?;
    slot.change(5, Revoke)?;
    assert_eq!(
        slot.verify(10, CONTEXT, &[], &[]).err(),
        Some(Error::Revoked)
    );
    Ok(())
}

#[test]
fn rotation_is_atomic() -> Result<(), &'static str> {
    let [a, b] = samples::<1312, 2420>(0, "ML-DSA-44")?;
    // A second buffer with identical public bytes is still the current key.
    let same = a.key;
    let body = transfer();
    let mut slot = KeySlot::new(ML, CONTEXT, key(&a.key, 4, 10..30))
        .map_err(|_| "bad ML-DSA configuration")?;
    assert_eq!(slot.change(4, Suspend), Ok(()));
    for (expected, next, reason) in [
        (3, key(&b.key, 5, 20..40), Error::Generation),
        (4, key(&b.key, 3, 20..40), Error::Generation),
        (4, key(&b.key, 4, 20..40), Error::Generation),
        (4, key(&[], 5, 20..20), Error::Window),
        (4, key(&[], 5, 20..40), Error::PublicKey),
        (4, key(&same, 5, 21..40), Error::SameKey),
        (4, key(&b.key, 5, 21..40), Error::NotYetValid),
        (4, key(&b.key, 5, 10..20), Error::Expired),
    ] {
        assert_eq!(slot.rotate(20, expected, next), Err(reason));
        assert_eq!(
            slot.verify(20, CONTEXT, &body, &a.signature).err(),
            Some(Error::Suspended)
        );
    }
    assert_eq!(slot.change(4, Resume), Ok(()));
    assert!(slot.verify(29, CONTEXT, &body, &a.signature).is_ok());
    assert_eq!(
        slot.verify(30, CONTEXT, &body, &a.signature).err(),
        Some(Error::Expired)
    );
    assert_eq!(slot.change(4, Suspend), Ok(()));
    assert_eq!(slot.rotate(30, 4, key(&b.key, 5, 30..40)), Ok(()));
    assert!(slot.verify(30, CONTEXT, &body, &b.signature).is_ok());
    assert_eq!(
        slot.verify(30, CONTEXT, &body, &a.signature).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(
        slot.verify(40, CONTEXT, &body, &b.signature).err(),
        Some(Error::Expired)
    );
    Ok(())
}

#[test]
fn generation_and_clock_limits() -> Result<(), Error> {
    let max = u64::MAX;
    let mut slot = KeySlot::new(SLH, CONTEXT, key(&[1; 32], 1, 0..max))?;
    let next = || key(&[2; 32], max, max - 1..max);
    assert_eq!(slot.rotate(max - 2, 1, next()), Err(Error::NotYetValid));
    // Even an unsuccessful rotation records trusted time.
    assert_eq!(slot.rotate(0, 0, next()), Err(Error::ClockRollback));
    slot.rotate(max - 1, 1, next())?;
    for generation in [0, 1, max] {
        assert_eq!(
            slot.rotate(max - 1, max, key(&[3; 32], generation, 0..max)),
            Err(Error::Generation)
        );
    }
    assert_eq!(
        slot.verify(max, CONTEXT, &[], &[]).err(),
        Some(Error::Expired)
    );
    assert_eq!(
        slot.verify(max - 1, CONTEXT, &[], &[]).err(),
        Some(Error::ClockRollback)
    );
    Ok(())
}

#[test]
fn execution_errors_propagate() {
    // Inject the result at the handoff boundary. These are execution failures,
    // even when both families use the same name for their internal error.
    let body = transfer();
    let failure = |error| checked(&body, Err(error)).err();
    assert_eq!(
        failure(Error::Ml(MlError::SamplingLimit)),
        Some(Error::Ml(MlError::SamplingLimit))
    );
    assert_eq!(
        failure(Error::Ml(MlError::Invariant)),
        Some(Error::Ml(MlError::Invariant))
    );
    assert_eq!(
        failure(Error::Slh(SlhError::Length)),
        Some(Error::Slh(SlhError::Length))
    );
    assert_eq!(
        failure(Error::Slh(SlhError::Invariant)),
        Some(Error::Slh(SlhError::Invariant))
    );
    assert_eq!(
        checked(&body, Ok(false)).err(),
        Some(Error::InvalidSignature)
    );
}
