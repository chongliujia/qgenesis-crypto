//! Public F01 fixture. The context and the complete DER pins are independent
//! of the local identity and revision selected by the application.

use super::{Confirmed, Error, Readback, Verifier};
use crate::{
    poly::MlDsa::Dsa65,
    slh::{Shape::S128, SlhDsa::Shake},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{
        Action, Scheme, State,
        pin::{
            Pin,
            tests::{ML_PINS, SLH_PINS},
        },
        registry::{Registration, Replacement},
    },
};

type Check<T = ()> = Result<T, &'static str>;
const ML: Scheme = Scheme::Ml(Dsa65);
const SLH: Scheme = Scheme::Slh(Shake(S128));
const REV: u64 = 17;
const ID: &[u8] = b"north";
const F01: &str = "591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c";

fn encoded<const N: usize>(scheme: Scheme, key: &[u8]) -> [u8; N] {
    let mut der = [0; N];
    assert_eq!(scheme.encode_spki(key, &mut der), Some(()));
    der
}

fn config<'key>(der: &'key [u8], digest: &str) -> Check<Registration<'key>> {
    Ok(Registration {
        identity: ID,
        scheme: ML,
        purpose: CONTEXT,
        pin: Pin {
            generation: 4,
            valid: 10..30,
            digest: decode_hex(digest)?,
        },
        der,
        revision: REV,
    })
}

fn registered(config: Registration<'_>) -> Check<Verifier<'_>> {
    Verifier::new(config).map_err(|_| "registration")
}

fn readback<'key>(verifier: &mut Verifier<'key>, sig: &[u8]) -> Check<Readback<'key>> {
    let mut doc = verifier
        .begin_document(12, CONTEXT, sig, 114, 114)
        .map_err(|_| "begin")?;
    assert!(size_of_val(&doc) <= 1056);
    assert_eq!(doc.update(&[]), Ok(()));
    for part in transfer().chunks(19) {
        assert_eq!(doc.update(part), Ok(()));
    }
    let second = doc.finish().map_err(|_| "signature")?;
    assert!(size_of_val(&second) <= 480);
    Ok(second)
}

fn confirm(mut copy: Readback<'_>) -> Check<Confirmed<'_>> {
    for part in transfer().chunks(17) {
        assert_eq!(copy.update(part), Ok(()));
    }
    assert_eq!(copy.update(&[]), Ok(()));
    let checked = copy.finish().map_err(|_| "copy")?;
    assert!(size_of_val(&checked) <= 224);
    Ok(checked)
}

fn receipt(mut signer: Verifier<'_>, sig: &[u8]) -> Check {
    let checked = confirm(readback(&mut signer, sig)?)?;
    let accepted = checked.accept(&mut signer, 29).map_err(|_| "receipt")?;
    assert!(size_of_val(&accepted) <= 64);
    assert_eq!(accepted.length(), 114);
    assert_eq!(accepted.generation(), 4);
    assert_eq!(*accepted.digest(), decode_hex::<32>(F01)?);
    assert!(matches!(signer.status(), (REV, 4, State::Enabled, 29)));
    Ok(())
}

#[test]
fn two_pass_receipt() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [first, _] = ML_PINS;
    let der = encoded::<1974>(ML, &a.key);
    receipt(registered(config(&der, first)?)?, &a.signature)?;

    let [b, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let [first, _] = SLH_PINS;
    let der = encoded::<50>(SLH, &b.key);
    let mut other = config(&der, first)?;
    other.scheme = SLH;
    receipt(registered(other)?, &b.signature)
}

#[test]
fn identity_and_revision() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [first, _] = ML_PINS;
    let der = encoded::<1974>(ML, &a.key);
    let identity = [0; 255];
    let mut other = identity;
    *other.last_mut().ok_or("identity")? = 1;
    let mut source = registered(Registration {
        identity: &identity,
        ..config(&der, first)?
    })?;
    let high_revision = (1_u64 << 32) + REV;
    let (_, shorter) = identity.split_last().ok_or("identity")?;
    for (name, revision, error) in [
        (other.as_slice(), REV, Error::Identity),
        (shorter, REV, Error::Identity),
        (other.as_slice(), high_revision, Error::Identity),
        (identity.as_slice(), high_revision, Error::Revision),
    ] {
        let matched = confirm(readback(&mut source, &a.signature)?)?;
        let mut target = registered(Registration {
            identity: name,
            revision,
            ..config(&der, first)?
        })?;
        assert_eq!(matched.accept(&mut target, 28).err(), Some(error));
        assert_eq!(target.status().3, 28);
        assert_eq!(
            target.change(27, revision, revision + 1, 4, Action::Suspend),
            Err(Error::ClockRollback)
        );
    }
    // The local identity is a byte sequence, independent of its address.
    let same = identity;
    let mut equivalent = registered(Registration {
        identity: &same,
        ..config(&der, first)?
    })?;
    let matched = confirm(readback(&mut source, &a.signature)?)?;
    assert!(matched.accept(&mut equivalent, 28).is_ok());
    Ok(())
}

#[test]
fn interrupted_authority() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [first, second] = ML_PINS;
    let der = encoded::<1974>(ML, &a.key);
    let next = encoded::<1974>(ML, &b.key);
    let mut signer = registered(config(&der, first)?)?;
    let mut doc = signer
        .begin_document(10, CONTEXT, &a.signature, 114, 114)
        .map_err(|_| "begin")?;
    assert_eq!(signer.change(11, REV, 18, 4, Action::Suspend), Ok(()));
    assert_eq!(doc.update(&transfer()), Ok(()));
    let copy = doc.finish().map_err(|_| "signature")?;
    assert_eq!(signer.change(12, 18, 19, 4, Action::Resume), Ok(()));
    assert_eq!(
        confirm(copy)?.accept(&mut signer, 12).err(),
        Some(Error::Revision)
    );
    assert!(matches!(signer.status(), (19, 4, State::Enabled, 12)));

    let matched = confirm(readback(&mut signer, &a.signature)?)?;
    assert_eq!(
        signer.change(13, 19, 20, 4, Action::Resume),
        Err(Error::Transition)
    );
    assert!(matches!(signer.status(), (19, 4, State::Enabled, 13)));
    assert!(matched.accept(&mut signer, 13).is_ok());

    let mut fresh = registered(config(&der, first)?)?;
    let matched = confirm(readback(&mut fresh, &a.signature)?)?;
    let mut pin = config(&next, second)?.pin;
    pin.generation = 5;
    let replacement = Replacement { pin, der: &next };
    assert_eq!(fresh.rotate(18, REV, 20, 4, replacement), Ok(()));
    assert_eq!(matched.accept(&mut fresh, 19).err(), Some(Error::Revision));
    assert!(matches!(fresh.status(), (20, 5, State::Enabled, 19)));
    Ok(())
}

#[test]
fn late_registration_and_time() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [first, second] = ML_PINS;
    let der = encoded::<1974>(ML, &a.key);
    let next = encoded::<1974>(ML, &b.key);
    let mut signer = registered(config(&der, first)?)?;
    let mut matched = || confirm(readback(&mut signer, &a.signature)?);
    let mut wrong_key = registered(config(&next, second)?)?;
    assert_eq!(
        matched()?.accept(&mut wrong_key, 15).err(),
        Some(Error::Registration)
    );
    let mut changed = config(&der, first)?;
    changed.pin.generation = 5;
    let mut changed = registered(changed)?;
    assert_eq!(
        matched()?.accept(&mut changed, 16).err(),
        Some(Error::Generation)
    );
    let mut future = registered(config(&der, first)?)?;
    assert_eq!(
        matched()?.accept(&mut future, 11).err(),
        Some(Error::ClockRollback)
    );
    assert_eq!(future.status().3, 11);

    let mut withdrawn = registered(config(&der, first)?)?;
    assert_eq!(withdrawn.change(18, REV, 21, 4, Action::Revoke), Ok(()));
    assert_eq!(
        matched()?.accept(&mut withdrawn, 17).err(),
        Some(Error::ClockRollback)
    );
    assert_eq!(
        matched()?.accept(&mut withdrawn, 18).err(),
        Some(Error::Revision)
    );
    assert_eq!(
        withdrawn
            .begin_document(19, CONTEXT, &a.signature, 114, 114)
            .err(),
        Some(Error::Revoked)
    );
    assert_eq!(
        matched()?.accept(&mut signer, 30).err(),
        Some(Error::Expired)
    );
    assert_eq!(signer.status().3, 30);
    Ok(())
}

#[test]
fn readback_failures() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [first, _] = ML_PINS;
    let der = encoded::<1974>(ML, &a.key);
    let mut signer = registered(config(&der, first)?)?;
    assert_eq!(
        signer
            .begin_document(11, CONTEXT, &a.signature, 114, 113)
            .err(),
        Some(Error::DocumentLimit)
    );
    let mut altered = transfer();
    *altered.last_mut().ok_or("body")? ^= 1;
    let mut begin = || {
        signer
            .begin_document(12, CONTEXT, &a.signature, 114, 114)
            .map_err(|_| "begin")
    };
    let mut original = begin()?;
    assert_eq!(original.update(&altered), Ok(()));
    assert_eq!(original.finish().err(), Some(Error::InvalidSignature));
    let mut extra = begin()?;
    assert_eq!(extra.update(&transfer()), Ok(()));
    assert_eq!(extra.update(&[0]), Err(Error::DocumentLength));
    assert_eq!(extra.finish().err(), Some(Error::DocumentAborted));

    let mut copy = readback(&mut signer, &a.signature)?;
    assert_eq!(copy.update(&altered), Ok(()));
    assert_eq!(copy.finish().err(), Some(Error::SnapshotMismatch));
    let short = readback(&mut signer, &a.signature)?;
    assert_eq!(short.finish().err(), Some(Error::DocumentLength));
    let mut extra = readback(&mut signer, &a.signature)?;
    assert_eq!(extra.update(&transfer()), Ok(()));
    assert_eq!(extra.update(&[0]), Err(Error::DocumentLength));
    assert_eq!(extra.update(&[]), Err(Error::DocumentAborted));
    assert_eq!(extra.finish().err(), Some(Error::DocumentAborted));
    Ok(())
}
