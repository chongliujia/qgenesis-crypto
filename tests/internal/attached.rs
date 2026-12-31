//! T103. Public F01 bodies and independently signed samples, without a frame header.

extern crate std;

use super::{Attached, Error, Verifier};
use crate::{
    poly::MlDsa::*,
    slh::{Shape::*, SlhDsa::*},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{
        Action, Error as Policy, Scheme,
        pin::{Pin, tests::ML_PINS},
        registry::{Registration, Replacement},
    },
};
use Error::{Aborted, Length, Limit, Verification, Workspace};
use Scheme::{Ml, Slh};
use std::{vec, vec::Vec};

type Check<T = ()> = Result<T, &'static str>;
const ML: Scheme = Ml(Dsa65);
const LIMIT: usize = 1_048_576;

// P71.3 and V93.4, repeated in transfer-signatures.txt order. OpenSSL 3.5.9
// and 4.1.0 independently computed (full DER pin, QGR1 at time 14) from
// columns 2 and 3, OID suffix 17..=31 and the first transfer-history body.
const ANSWERS: [(&str, &str); 15] = [
    (
        "14bd7014a08be3789a26ef96041cfc0755a46182cd06db538aadbf35a2665fc8",
        "5fa2732ed22b8e843376113aab2791bdd90907d33790e33138711385953a28d1",
    ),
    (
        "f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b",
        "08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606",
    ),
    (
        "60dcfeedd66a2ba83098eb9100a3d500527a82acebbc1b5bebda815a937fb3c5",
        "f20cd4a51714abaf3f5897793c91fd9f56989045ba3081a129f2e7aaac55dbe6",
    ),
    (
        "a6099f7df15ec16769b5d9d7c290f39af7240ebfed14d1f877c640cd68603e05",
        "b4b7cdac1379aea1817133842b09e48128c3b84a0a20a1573db243e1c25e8e04",
    ),
    (
        "814390a9f9b6044e10df74f274ceeaaa600e2c733bc47b372e1e20478b17a49e",
        "1ccc7cc3fb0cc9dda4cfc2736be16731f58a1ae9256d22cb24acd115c5fb3f5a",
    ),
    (
        "47e5d7f86b4a839d8a94e46d5962cccd171a98944f7ecb2c949bfc1486dc1459",
        "766c2efd1d13f69fd5a856ff2cc46fb3cecdc3879892e6ec5028419993847a69",
    ),
    (
        "16a9ada10eebdeb0aee21e6cc1771825ff1f26ef5a4a244bfc1295a0cf8a28e3",
        "f0380936ccf0ae403c390b7e51db7acb102a03b1fd0860f20465720d6c6f75dd",
    ),
    (
        "0f28bb2580c5f13d20e906fc04898c759aaa89b6ea4e0f4d4e17c26c8f7c7485",
        "0bcb933a33c406458958d09eb0dda3cb7d37fd1b29036b4769b83b1c5a95f08f",
    ),
    (
        "38ba4c801167991456dc5e48039001be60ebe8e3b68dd5234547dc048e9ed0cf",
        "d4abd609a64cc2d4eb3683d59d4f93f80865946d488eb0734e375b343ccf8b04",
    ),
    (
        "bc483520c2213e9ad10c84f946b2625d02fc80b1af18969c35a6ebc30e4e3a46",
        "e99d13610602d8065f755392ce57bcb3c57a6bb6ea89bea7cbf5c701892babe1",
    ),
    (
        "99449c1282c9225b39aa8420b8c6d4d7ff93bb871c980183c277c77b4b5e6835",
        "20facd34de30d3e1df49090c024954ae84861ea8752191b43d3f2ba35e8a53e8",
    ),
    (
        "bb2061a9107f7dd905405a5f6a3a38054edc8a571ffa8b1b0d7ef0b9fd5b859d",
        "d2e75fcc23d347b1149db9f2c16394d212d332fa65b68cc2c0b104565a66f645",
    ),
    (
        "d172ae73789843b23c75a5eef65d61aecfb8a7482898dfb54af14ed987d178ba",
        "d2eca9b3ce31c915893f5a11b31b698ead141d6875c6083228b8b25de988c21c",
    ),
    (
        "6f29dfb4520c9698e000d15028b2ef4797c4cd6425d46fc3ec0ae35611ba6231",
        "3f41c2a2553134e9404b575ac39279cb8aca4b55526104b71338e050955866b3",
    ),
    (
        "b4405a14689c7a198473dddc24fb1ef18394b01f5f536c84c0457a501c6e6d80",
        "dbc853b00130a6885c88306cbd674397b546328c0ba6e15d72addbf3358cfa8c",
    ),
];

fn registration<'a>(scheme: Scheme, der: &'a [u8], pin: &str) -> Check<Registration<'a>> {
    Ok(Registration {
        identity: b"node-A",
        purpose: CONTEXT,
        scheme,
        revision: 7,
        pin: Pin {
            generation: 4,
            valid: 10..30,
            digest: decode_hex(pin)?,
        },
        der,
    })
}

fn signed_body(signature: &[u8]) -> Vec<u8> {
    let mut bytes = transfer().to_vec();
    bytes.extend_from_slice(signature);
    bytes
}

fn check_lengths<const S: usize>(verifier: &Verifier<'_>) {
    // S is taken from T73, independently of the signature layout code.
    assert_eq!(verifier.attached_len(0), Ok(S));
    assert_eq!(verifier.attached_len(114), Ok(114 + S));
    assert_eq!(verifier.attached_len(LIMIT), Ok(LIMIT + S));
    assert_eq!(verifier.attached_len(LIMIT + 1), Err(Limit));
    assert_eq!(verifier.attached_len(usize::MAX), Err(Limit));
    assert_eq!(verifier.status().3, 0);
}

fn verify<const K: usize, const S: usize>(
    row: usize,
    name: &str,
    scheme: Scheme,
    width: usize,
) -> Check {
    let [sample, _] = samples::<K, S>(row, name)?;
    let (pin, seal) = *ANSWERS.get(row).ok_or("answer")?;
    let mut der = vec![0; scheme.spki_len()];
    scheme.encode_spki(&sample.key, &mut der).ok_or("DER")?;
    let mut verifier = Verifier::new(registration(scheme, &der, pin)?).map_err(|_| "pin")?;
    check_lengths::<S>(&verifier);

    let mut data = signed_body(&sample.signature);
    let mut workspace = vec![0xa5; 114 + S + 7];
    let body_ptr = workspace.as_ptr();
    let signature_ptr = workspace.split_at(114).1.as_ptr();
    let mut receive = verifier
        .begin_attached(10, CONTEXT, 114, &mut workspace)
        .map_err(|_| "begin")?;
    assert_eq!(receive.remaining(), Ok(114 + S));
    let mut left = 114 + S;
    for chunk in data.chunks_mut(width) {
        assert_eq!(receive.update(chunk), Ok(()));
        chunk.fill(0);
        left -= chunk.len();
        assert_eq!(receive.update(&[]), Ok(()));
        assert_eq!(receive.remaining(), Ok(left));
    }
    let record = receive.finish(&mut verifier, 14).map_err(|_| "finish")?;
    assert_eq!(record.message().as_ptr(), body_ptr);
    assert_eq!(record.signature().as_ptr(), signature_ptr);
    assert_eq!(record.message(), transfer());
    assert_eq!(record.signature(), sample.signature);
    assert_eq!(record.seal(), decode_hex(seal)?);
    assert_eq!(record.snapshot().as_bytes(), snapshot(pin)?);
    assert_eq!(workspace.split_at(114 + S).1, [0xa5; 7]);
    Ok(())
}

fn snapshot(pin: &str) -> Check<Vec<u8>> {
    // V90.2 at acceptance, assembled without the checkpoint writer.
    let mut snapshot = decode_hex::<38>(
        "51475631060900000000000000070000000000000004000000000000000a000000000000001e",
    )?
    .to_vec();
    snapshot.extend(decode_hex::<32>(pin)?);
    snapshot.extend(decode_hex::<25>(
        "6e6f64652d415147582f54582f763100000000000000000e00",
    )?);
    Ok(snapshot)
}

#[test]
fn all_registered_schemes() -> Check {
    // Exercise the exact join, one byte before/after, bytewise input, mixed
    // chunk sizes and a single chunk containing the entire signed payload.
    verify::<1312, 2420>(0, "ML-DSA-44", Ml(Dsa44), 113)?;
    verify::<1952, 3309>(1, "ML-DSA-65", ML, 1500)?;
    verify::<2592, 4627>(2, "ML-DSA-87", Ml(Dsa87), 115)?;
    verify::<32, 7856>(3, "SLH-DSA-SHA2-128s", Slh(Sha2(S128)), 114)?;
    verify::<32, 17088>(4, "SLH-DSA-SHA2-128f", Slh(Sha2(F128)), 1024)?;
    verify::<48, 16224>(5, "SLH-DSA-SHA2-192s", Slh(Sha2(S192)), 135)?;
    verify::<48, 35664>(6, "SLH-DSA-SHA2-192f", Slh(Sha2(F192)), 136)?;
    verify::<64, 29792>(7, "SLH-DSA-SHA2-256s", Slh(Sha2(S256)), 137)?;
    verify::<64, 49856>(8, "SLH-DSA-SHA2-256f", Slh(Sha2(F256)), 49970)?;
    verify::<32, 7856>(9, "SLH-DSA-SHAKE-128s", Slh(Shake(S128)), 1)?;
    verify::<32, 17088>(10, "SLH-DSA-SHAKE-128f", Slh(Shake(F128)), 4093)?;
    verify::<48, 16224>(11, "SLH-DSA-SHAKE-192s", Slh(Shake(S192)), 63)?;
    verify::<48, 35664>(12, "SLH-DSA-SHAKE-192f", Slh(Shake(F192)), 64)?;
    verify::<64, 29792>(13, "SLH-DSA-SHAKE-256s", Slh(Shake(S256)), 65)?;
    verify::<64, 49856>(14, "SLH-DSA-SHAKE-256f", Slh(Shake(F256)), 16384)
}

fn ml_fixture() -> Check<([u8; 1974], Vec<u8>)> {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut der = [0; 1974];
    ML.encode_spki(&a.key, &mut der).ok_or("ML DER")?;
    Ok((der, signed_body(&a.signature)))
}

fn signer(der: &[u8]) -> Check<Verifier<'_>> {
    Verifier::new(registration(ML, der, ML_PINS[0])?).map_err(|_| "signer")
}

#[test]
fn size_and_authorization() -> Check {
    use crate::verification::registry::receipt::Recorded;
    use core::mem::size_of;
    assert!(size_of::<Attached<'_, '_>>() <= 160);
    assert!(size_of::<Recorded<'_>>() <= 1024);
    let (der, _) = ml_fixture()?;
    let mut live = signer(&der)?;
    let mut short = [0x5a; 3422];
    for (time, purpose, count, failure) in [
        (9, CONTEXT, usize::MAX, Verification(Policy::NotYetValid)),
        (10, b"QGX/TX/v2", LIMIT + 1, Verification(Policy::Purpose)),
        (11, CONTEXT, LIMIT + 1, Limit),
        (12, CONTEXT, 114, Workspace),
    ] {
        assert_eq!(
            live.begin_attached(time, purpose, count, &mut short).err(),
            Some(failure)
        );
        assert_eq!(live.status().3, time);
        assert_eq!(short, [0x5a; 3422]);
    }
    let mut full = vec![0x5a; LIMIT + 3309];
    let mut exact = live
        .begin_attached(12, CONTEXT, LIMIT, &mut full)
        .map_err(|_| "maximum")?;
    assert_eq!(exact.remaining(), Ok(LIMIT + 3309));
    assert_eq!(exact.update(&[1]), Ok(()));
    assert_eq!(exact.finish(&mut live, 13).err(), Some(Length));
    assert_eq!(live.status().3, 13);
    assert_eq!(live.change(14, 7, 8, 4, Action::Suspend), Ok(()));
    assert_eq!(
        live.begin_attached(15, CONTEXT, 114, &mut short).err(),
        Some(Verification(Policy::Suspended))
    );
    assert_eq!(live.status().3, 15);

    // The D80 empty sample still requires every byte of its signature.
    let line = include_str!("../vectors/document-signatures.txt")
        .lines()
        .nth(4)
        .ok_or("empty file")?;
    let fields = line.strip_prefix("ML-DSA-65 empty ").ok_or("label")?;
    let (key, signature) = fields.split_once(' ').ok_or("fields")?;
    let der = decode_hex::<1974>(key)?;
    let signature = decode_hex::<3309>(signature)?;
    let mut config = registration(
        ML,
        &der,
        "344a367e16f939a2553d83b89d4a3cacb0712d1dd5ce08df872377d1a8a364d2",
    )?;
    config.purpose = b"QGX/FILE/v1";
    let mut file = Verifier::new(config).map_err(|_| "file signer")?;
    let mut scratch = [0; 3309];
    let mut stream = file
        .begin_attached(10, b"QGX/FILE/v1", 0, &mut scratch)
        .map_err(|_| "empty")?;
    assert_eq!(stream.remaining(), Ok(3309));
    assert_eq!(stream.update(&signature), Ok(()));
    let recorded = stream
        .finish(&mut file, 10)
        .map_err(|_| "empty signature")?;
    assert!(recorded.message().is_empty());
    assert_eq!(recorded.signature(), signature);
    Ok(())
}

#[test]
fn partial_and_overflow() -> Check {
    let (der, data) = ml_fixture()?;
    let mut live = signer(&der)?;
    let mut scratch = [0; 3423];
    for length in [0, 1, 113, 114, 115, 3422] {
        // Even if stale bytes complete a valid signature, they are not input.
        scratch.copy_from_slice(&data);
        let mut part = live
            .begin_attached(10, CONTEXT, 114, &mut scratch)
            .map_err(|_| "begin")?;
        assert_eq!(part.update(data.split_at(length).0), Ok(()));
        assert_eq!(part.remaining(), Ok(3423 - length));
        assert_eq!(part.finish(&mut live, 10).err(), Some(Length));
    }
    let mut plus = data;
    plus.push(0xff);
    for length in [0, 113, 114, 3422, 3423] {
        scratch.fill(0x5a);
        let (prefix, too_much) = plus.split_at(length);
        let mut part = live
            .begin_attached(11, CONTEXT, 114, &mut scratch)
            .map_err(|_| "begin")?;
        assert_eq!(part.update(prefix), Ok(()));
        assert_eq!(part.update(too_much), Err(Length));
        assert_eq!(part.remaining(), Err(Aborted));
        assert_eq!(part.update(&[]), Err(Aborted));
        assert_eq!(part.update(&[0]), Err(Aborted));
        assert_eq!(part.finish(&mut live, 11).err(), Some(Aborted));
        let (written, untouched) = scratch.split_at(length);
        assert_eq!(written, prefix);
        assert!(untouched.iter().all(|&b| b == 0x5a));
    }
    let mut part = live
        .begin_attached(12, CONTEXT, 114, &mut scratch)
        .map_err(|_| "begin")?;
    assert_eq!(part.update(&plus), Err(Length));
    assert_eq!(
        part.finish(&mut live, 11).err(),
        Some(Verification(Policy::ClockRollback))
    );
    Ok(())
}

#[test]
fn invalid_complete_payloads() -> Check {
    let (der, mut bytes) = ml_fixture()?;
    let mut live = signer(&der)?;
    let mut scratch = [0; 3423];
    for (index, offset) in [0, 113, 114, 3422].into_iter().enumerate() {
        let time = 10 + u64::try_from(index).map_err(|_| "time")?;
        *bytes.get_mut(offset).ok_or("missing input")? ^= 1;
        let mut stream = live
            .begin_attached(time, CONTEXT, 114, &mut scratch)
            .map_err(|_| "begin")?;
        for byte in bytes.chunks(1) {
            stream.update(byte).map_err(|_| "update")?;
        }
        assert_eq!(
            stream.finish(&mut live, time + 1).err(),
            Some(Verification(Policy::InvalidSignature))
        );
        assert_eq!(live.status().3, time + 1);
        *bytes.get_mut(offset).ok_or("missing input")? ^= 1;
    }
    Ok(())
}

fn ready<'k, 'b>(
    live: &mut Verifier<'k>,
    bytes: &[u8],
    workspace: &'b mut [u8],
) -> Check<Attached<'k, 'b>> {
    let mut stream = live
        .begin_attached(14, CONTEXT, 114, workspace)
        .map_err(|_| "begin")?;
    stream.update(bytes).map_err(|_| "update")?;
    Ok(stream)
}

#[test]
fn changed_registration() -> Check {
    let (der, data) = ml_fixture()?;
    let [_, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut alternate = [0; 1974];
    ML.encode_spki(&b.key, &mut alternate).ok_or("B DER")?;
    let mut live = signer(&der)?;
    let mut scratch = [0; 3423];
    for (field, expected) in [
        (0, Policy::Identity),
        (1, Policy::Revision),
        (2, Policy::Generation),
        (3, Policy::Registration),
        (4, Policy::Registration),
        (5, Policy::Registration),
        (6, Policy::Registration),
    ] {
        let mut changed = registration(ML, &der, ML_PINS[0])?;
        match field {
            0 => changed.identity = b"node-B",
            1 => changed.revision |= 1 << 63,
            2 => changed.pin.generation |= 1 << 63,
            3 => changed.pin.valid.start = 9,
            4 => changed.pin.valid.end = 31,
            5 => changed.purpose = b"QGX/TX/v2",
            _ => changed = registration(ML, &alternate, ML_PINS[1])?,
        }
        let mut other = Verifier::new(changed).map_err(|_| "other registration")?;
        assert_eq!(
            ready(&mut live, &data, &mut scratch)?
                .finish(&mut other, 15)
                .err(),
            Some(Verification(expected))
        );
        assert_eq!(other.status().3, 15);
    }

    // P71.3. Same raw public key, original context and signature sizes, different OID.
    let [a, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let mut shake = [0; 50];
    let mut sha2 = [0; 50];
    let first = Slh(Shake(S128));
    let second = Slh(Sha2(S128));
    first.encode_spki(&a.key, &mut shake).ok_or("SHAKE DER")?;
    second.encode_spki(&a.key, &mut sha2).ok_or("SHA2 DER")?;
    let mut signer =
        Verifier::new(registration(first, &shake, ANSWERS[9].0)?).map_err(|_| "SHAKE")?;
    let mut other = Verifier::new(registration(
        second,
        &sha2,
        "e67633aa01f3f1d9083b6ecd09a8f50a4d6474136e344903ac23055e0e9914b2",
    )?)
    .map_err(|_| "SHA2")?;
    let mut scratch = [0; 7970];
    let stream = ready(&mut signer, &signed_body(&a.signature), &mut scratch)?;
    assert_eq!(
        stream.finish(&mut other, 14).err(),
        Some(Verification(Policy::Registration))
    );
    Ok(())
}

#[test]
fn management_and_time() -> Check {
    let (der, data) = ml_fixture()?;
    let mut scratch = [0; 3423];
    let mut live = signer(&der)?;
    let pending = ready(&mut live, &data, &mut scratch)?;
    let mut older = signer(&der)?;
    assert_eq!(
        pending.finish(&mut older, 13).err(),
        Some(Verification(Policy::ClockRollback))
    );
    assert_eq!(older.status().3, 13);
    let pending = ready(&mut live, &data, &mut scratch)?;
    assert_eq!(live.change(15, 7, 8, 4, Action::Suspend), Ok(()));
    assert_eq!(live.change(16, 8, 9, 4, Action::Resume), Ok(()));
    assert_eq!(
        pending.finish(&mut live, 17).err(),
        Some(Verification(Policy::Revision))
    );
    assert_eq!(live.status().3, 17);
    let mut live = signer(&der)?;
    let pending = ready(&mut live, &data, &mut scratch)?;
    assert_eq!(live.change(16, 7, 8, 4, Action::Revoke), Ok(()));
    assert_eq!(
        pending.finish(&mut live, 15).err(),
        Some(Verification(Policy::ClockRollback))
    );
    assert_eq!(
        live.begin_attached(17, CONTEXT, 114, &mut scratch).err(),
        Some(Verification(Policy::Revoked))
    );
    // Even with matching registration fields the live policy still applies.
    let mut enabled = registration(ML, &der, ML_PINS[0])?;
    enabled.revision = 8;
    let mut alternate = Verifier::new(enabled).map_err(|_| "enabled")?;
    let pending = ready(&mut alternate, &data, &mut scratch)?;
    assert_eq!(
        pending.finish(&mut live, 18).err(),
        Some(Verification(Policy::Revoked))
    );

    let [_, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut next = [0; 1974];
    ML.encode_spki(&b.key, &mut next).ok_or("second DER")?;
    let mut live = signer(&der)?;
    let pending = ready(&mut live, &data, &mut scratch)?;
    let mut replacement = registration(ML, &next, ML_PINS[1])?;
    replacement.pin.generation = 5;
    assert_eq!(
        live.rotate(
            15,
            7,
            8,
            4,
            Replacement {
                pin: replacement.pin,
                der: &next
            }
        ),
        Ok(())
    );
    assert_eq!(
        pending.finish(&mut live, 16).err(),
        Some(Verification(Policy::Revision))
    );

    let mut live = signer(&der)?;
    assert_eq!(
        ready(&mut live, &data, &mut scratch)?
            .finish(&mut live, 30)
            .err(),
        Some(Verification(Policy::Expired))
    );
    assert_eq!(live.status().3, 30);
    Ok(())
}

#[path = "attached/prefix.rs"]
mod prefix;
