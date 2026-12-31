//! V93.3–4. Independent archive commitments from OpenSSL, including negative cases.

extern crate std;

use super::{Error, Registration, Verifier, checkpoint, recheck};
use crate::{
    poly::MlDsa::Dsa65,
    slh::{Shape::S128, SlhDsa},
    tests::{
        decode_hex,
        history_vectors::Corpus,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{
        Action, Error as Policy, Scheme,
        pin::{
            Pin,
            tests::{ML_PINS, SLH_PINS},
        },
    },
};
use Error::{Seal, Snapshot, Verification};
use std::vec;

type Check<T = ()> = Result<T, &'static str>;
const ML: Scheme = Scheme::Ml(Dsa65);
const QGR: &str = "08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606";
const QGV: &str = "be31335b49748022eaa83a16b5754eaca0a483172444e077340c5d6ae0d9560a";
const SLH_QGR: &str = "e99d13610602d8065f755392ce57bcb3c57a6bb6ea89bea7cbf5c701892babe1";

fn config(der: &[u8]) -> Check<Registration<'_>> {
    Ok(Registration {
        identity: b"node-A",
        purpose: CONTEXT,
        revision: 7,
        scheme: ML,
        pin: Pin {
            generation: 4,
            valid: 10..30,
            digest: decode_hex(ML_PINS[0])?,
        },
        der,
    })
}

fn public_key(raw: &[u8]) -> Check<[u8; 1974]> {
    let mut der = [0; 1974];
    ML.encode_spki(raw, &mut der).ok_or("A DER")?;
    Ok(der)
}

#[test]
fn frozen_receipt_and_isolated_clock() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = public_key(&a.key)?;
    let body = transfer();
    let mut live = Verifier::new(config(&der)?).map_err(|_| "A")?;
    let at_acceptance = live
        .verify_recorded(14, CONTEXT, &body, &a.signature)
        .map_err(|_| "A signature")?;
    assert_eq!(at_acceptance.message(), body);
    assert_eq!(at_acceptance.seal(), decode_hex(QGR)?);
    assert_eq!(at_acceptance.snapshot().seal(), decode_hex(QGV)?);
    let bytes: [u8; 95] = at_acceptance
        .snapshot()
        .as_bytes()
        .try_into()
        .map_err(|_| "QGV1")?;

    live.change(20, 7, 8, 4, Action::Revoke)
        .map_err(|_| "revoke")?;
    let revoked = live.checkpoint();
    let historic = recheck(
        config(&der)?,
        &bytes,
        &decode_hex(QGR)?,
        &body,
        &a.signature,
    )
    .map_err(|_| "historical acceptance")?;
    assert_eq!(historic.message(), body);
    assert_eq!(live.checkpoint().as_bytes(), revoked.as_bytes());
    for (now, reason) in [(14, Policy::ClockRollback), (20, Policy::Revoked)] {
        assert_eq!(
            live.verify_recorded(now, CONTEXT, &body, &a.signature)
                .err(),
            Some(Verification(reason))
        );
    }
    Ok(())
}

#[test]
fn slh_frozen_commitment() -> Check {
    let [a, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let scheme = Scheme::Slh(SlhDsa::Shake(S128));
    let mut der = [0; 50];
    scheme.encode_spki(&a.key, &mut der).ok_or("SLH DER")?;
    let registration = || -> Check<_> {
        let mut slot = config(&der)?;
        slot.scheme = scheme;
        slot.pin.digest = decode_hex(SLH_PINS[0])?;
        Ok(slot)
    };
    let body = transfer();
    let mut live = Verifier::new(registration()?).map_err(|_| "SLH")?;
    let receipt = live
        .verify_recorded(14, CONTEXT, &body, &a.signature)
        .map_err(|_| "SLH signature")?;
    let anchor = decode_hex(SLH_QGR)?;
    assert_eq!(receipt.seal(), anchor);
    let snap = receipt.snapshot().as_bytes();
    let result =
        recheck(registration()?, snap, &anchor, &body, &a.signature).map_err(|_| "SLH receipt")?;
    assert_eq!(result.message(), body);
    Ok(())
}

#[test]
fn matching_seal_does_not_skip_verification() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = public_key(&a.key)?;
    let mut live = Verifier::new(config(&der)?).map_err(|_| "A")?;
    let body = transfer();
    live.verify(14, CONTEXT, &body, &a.signature)
        .map_err(|_| "A signature")?;
    let snap: [u8; 95] = live
        .checkpoint()
        .as_bytes()
        .try_into()
        .map_err(|_| "snapshot")?;
    // V90: t = 70 + 6 + 9, then one status byte and eight clock bytes.
    for (code, clock, seal, refusal) in [
        (
            0,
            9_u64,
            "35820617de25df1aadf36d4631cd558e18a428052ff02ae4ac7d1b8aa03c3215",
            Policy::NotYetValid,
        ),
        (
            0,
            30,
            "5613ad5e95099249eae90058aa6ce06338c16127b0e7ac272821867f7d9a864d",
            Policy::Expired,
        ),
        (
            1,
            14,
            "0b23d511e2b787cfe9d6019d9e2ce97b2d3ab6af1e58fc36ac09486ea288e735",
            Policy::Suspended,
        ),
        (
            2,
            14,
            "ad0ff385ebe2fd24cadbf81cf96b0d82f37745317a90da2b97d06636de7078c6",
            Policy::Revoked,
        ),
    ] {
        let mut bytes = snap;
        bytes[85] = code;
        bytes[86..94].copy_from_slice(&clock.to_be_bytes());
        assert_eq!(
            recheck(
                config(&der)?,
                &bytes,
                &decode_hex(seal)?,
                &body,
                &a.signature
            )
            .err(),
            Some(Verification(refusal))
        );
    }
    let c = Corpus::load()?;
    let (first, sig) = c.item(0)?;
    assert_eq!(first, &body);
    let other = decode_hex("d29321b8d8add83d8ea4f52ae5b1aa773eb5c96d8510cdacc44437ec3249c1a6")?;
    assert_eq!(
        recheck(config(&der)?, &snap, &other, first, sig).err(),
        Some(Verification(Policy::InvalidSignature))
    );
    Ok(())
}

#[test]
fn binds_archive_and_configuration() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = public_key(&a.key)?;
    let mut live = Verifier::new(config(&der)?).map_err(|_| "A")?;
    let body = transfer();
    let record = live
        .verify_recorded(14, CONTEXT, &body, &a.signature)
        .map_err(|_| "A")?;
    let snap = record.snapshot().as_bytes();
    let seal = decode_hex(QGR)?;
    let reject = |bytes: &[u8], msg: &[u8], sig: &[u8], reason| -> Check {
        assert_eq!(
            recheck(config(&der)?, bytes, &seal, msg, sig).err(),
            Some(reason)
        );
        Ok(())
    };
    for length in 0..95 {
        let reason = if length < 82 {
            Snapshot(checkpoint::Error::Length)
        } else {
            Seal
        };
        reject(snap.split_at(length).0, &body, &a.signature, reason)?;
    }
    for pos in 0..95 {
        let mut bytes = snap.to_vec();
        *bytes.get_mut(pos).ok_or("byte")? ^= 1;
        reject(&bytes, &body, &a.signature, Seal)?;
    }
    reject(&[0; 846], &body, &a.signature, Seal)?;
    reject(
        &[0; 847],
        &body,
        &a.signature,
        Snapshot(checkpoint::Error::Length),
    )?;
    reject(snap, &[], &a.signature, Seal)?;
    reject(snap, &body, &[], Seal)?;
    reject(snap, &body, &a.signature[..3308], Seal)?;
    reject(snap, &a.signature, &body, Seal)?;
    for field in 0..4 {
        let mut wrong = config(&der)?;
        match field {
            0 => wrong.identity = b"node-B",
            1 => wrong.purpose = b"QGX/TX/v2",
            2 => wrong.pin.generation += 1,
            _ => wrong.revision += 1,
        }
        assert_eq!(
            recheck(wrong, snap, &seal, &body, &a.signature).err(),
            Some(Snapshot(checkpoint::Error::Binding))
        );
    }
    Ok(())
}

#[test]
fn archive_limits_advance_time() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = public_key(&a.key)?;
    let mut live = Verifier::new(config(&der)?).map_err(|_| "A")?;
    let bytes = vec![0; 1_048_577];
    let boundary = bytes.split_at(1_048_576).0;
    let large_sig = bytes.split_at(49_857).0;
    let largest = bytes.split_at(49_856).0;
    for (msg, sig) in [(bytes.as_slice(), largest), (boundary, large_sig)] {
        assert_eq!(
            live.verify_recorded(21, CONTEXT, msg, sig).err(),
            Some(Error::Limit)
        );
        assert_eq!(live.status().3, 21);
        assert_eq!(
            recheck(config(&der)?, &[], &[0; 32], msg, sig).err(),
            Some(Error::Limit)
        );
    }
    assert_eq!(
        live.verify_recorded(20, CONTEXT, &bytes, large_sig).err(),
        Some(Verification(Policy::ClockRollback))
    );
    assert_eq!(
        live.verify_recorded(22, CONTEXT, boundary, largest).err(),
        Some(Verification(Policy::InvalidSignature))
    );
    assert_eq!(
        recheck(config(&der)?, &[], &[0; 32], boundary, largest).err(),
        Some(Snapshot(checkpoint::Error::Length))
    );
    assert_eq!(
        live.verify_recorded(23, b"other", &transfer(), &a.signature)
            .err(),
        Some(Verification(Policy::Purpose))
    );
    assert_eq!(live.status().3, 23);
    Ok(())
}
