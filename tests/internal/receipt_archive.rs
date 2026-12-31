//! V97. Public layouts from D02/S12 and independently assembled V93.4 receipts.

extern crate std;

use super::{Batch, Bindings, Entry, Error, Plan, Registration};
use crate::{
    poly::MlDsa::{Dsa44, Dsa65, Dsa87},
    slh::{Shape::*, SlhDsa::*},
    tests::{
        decode_hex,
        history_vectors::Corpus,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{
        Error as Policy, Scheme,
        pin::{
            Pin,
            tests::{ML_PINS, SLH_PINS},
        },
        registry::{checkpoint, receipt},
    },
};
use Scheme::{Ml, Slh};
use core::mem::size_of;
use std::vec::Vec;

type Check<T = ()> = Result<T, &'static str>;
const ML: Scheme = Ml(Dsa65);
const SLH: Scheme = Slh(Shake(S128));
const FIRST: &str = "08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606";
const WRONG_KEY: &str = "d29321b8d8add83d8ea4f52ae5b1aa773eb5c96d8510cdacc44437ec3249c1a6";
const OTHER: &str = "e99d13610602d8065f755392ce57bcb3c57a6bb6ea89bea7cbf5c701892babe1";

fn layout(scheme: Scheme, der: &[u8]) -> Entry<'_> {
    Entry {
        registration: Registration {
            identity: b"node-A",
            purpose: CONTEXT,
            scheme,
            revision: 7,
            pin: Pin {
                generation: 4,
                valid: 10..30,
                digest: [0; 32],
            },
            der,
        },
        retired: 0,
        message_bytes: 114,
        seal: [0; 32],
    }
}

fn trusted<'a>(scheme: Scheme, der: &'a [u8], seal: &str) -> Check<Entry<'a>> {
    let mut entry = layout(scheme, der);
    entry.registration.pin.digest = decode_hex(if scheme == ML {
        ML_PINS[0]
    } else {
        SLH_PINS[0]
    })?;
    entry.seal = decode_hex(seal)?;
    Ok(entry)
}

// Assemble the 95-byte QGV1 from its fields, without the checkpoint writer.
fn archive(pin: &str, signature: &[u8]) -> Check<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend(decode_hex::<38>(
        "51475631060900000000000000070000000000000004000000000000000a000000000000001e",
    )?);
    bytes.extend(decode_hex::<32>(pin)?);
    bytes.extend(decode_hex::<25>(
        "6e6f64652d415147582f54582f763100000000000000000e00",
    )?);
    bytes.extend(transfer());
    bytes.extend(signature);
    Ok(bytes)
}

fn check<'m>(entries: &[Entry<'_>], bytes: &'m [u8]) -> Result<Batch<'m>, Error> {
    Plan::new(entries, 16, usize::MAX)?.verify(bytes)
}

#[test]
fn all_signature_layouts() -> Check {
    // Independent size tables, including DER overhead. Planning does not
    // authenticate the key. A regular slice of zeros suffices here.
    let lengths = |scheme: Scheme, der: usize, signature: usize| -> Check {
        let buffer = [0_u8; 2615];
        let expected = 95 + 114 + signature;
        let entries = [layout(scheme, buffer.split_at(der).0)];
        assert_eq!(
            Plan::new(&entries, 1, expected).map(|p| p.bytes()),
            Ok(expected)
        );
        assert_eq!(
            Plan::new(&entries, 1, expected - 1).err(),
            Some(Error::Budget)
        );
        for wrong in [der - 1, der + 1] {
            let bad = [layout(scheme, buffer.split_at(wrong).0)];
            assert_eq!(Plan::new(&bad, 1, usize::MAX).err(), Some(Error::Layout(0)));
        }
        Ok(())
    };
    lengths(Ml(Dsa44), 1334, 2420)?;
    lengths(ML, 1974, 3309)?;
    lengths(Ml(Dsa87), 2614, 4627)?;
    for (shape, der, sig) in [
        (S128, 50, 7856),
        (F128, 50, 17_088),
        (S192, 66, 16_224),
        (F192, 66, 35_664),
        (S256, 82, 29_792),
        (F256, 82, 49_856),
    ] {
        lengths(Slh(Sha2(shape)), der, sig)?;
        lengths(Slh(Shake(shape)), der, sig)?;
    }
    Ok(())
}

#[test]
fn count_and_byte_ceilings() {
    assert!(size_of::<Bindings<'_>>() <= 1280);
    assert!(size_of::<Batch<'_>>() <= 264);
    let entries: [_; 17] = core::array::from_fn(|_| {
        let mut entry = layout(Slh(Sha2(F256)), &[0; 82]);
        entry.registration.identity = &[0; 255];
        entry.registration.purpose = &[0xff; 255];
        entry.retired = 8;
        entry.message_bytes = 1_048_576;
        entry
    });
    let full = &entries[..16];
    for (group, allowed) in [
        (&entries[..0], 16),
        (&entries[..1], 0),
        (full, 15),
        (&entries[..], usize::MAX),
    ] {
        assert_eq!(
            Plan::new(group, allowed, usize::MAX).err(),
            Some(Error::Count)
        );
    }
    assert_eq!(
        Plan::new(full, 16, 17_588_448).map(|p| p.bytes()),
        Ok(17_588_448)
    );
    assert_eq!(Plan::new(full, 16, 17_588_447).err(), Some(Error::Budget));
    let mut smallest = layout(Ml(Dsa44), &[0; 1334]);
    smallest.registration.identity = &[0];
    smallest.registration.purpose = &[0];
    smallest.message_bytes = 0;
    assert_eq!(Plan::new(&[smallest], 1, 2502).map(|p| p.bytes()), Ok(2502));
}

#[test]
fn invalid_late_layout_precedes_input() {
    for case in 0..8 {
        let mut bad = layout(ML, &[0; 1974]);
        match case {
            0 => bad.registration.identity = &[],
            1 => bad.registration.purpose = &[],
            2 => bad.registration.identity = &[0; 256],
            3 => bad.registration.purpose = &[0; 256],
            4 => bad.retired = 9,
            5 => bad.retired = usize::MAX,
            6 => bad.message_bytes = 1_048_577,
            _ => bad.message_bytes = usize::MAX,
        }
        assert_eq!(
            check(&[layout(ML, &[0; 1974]), bad], &[]).err(),
            Some(Error::Layout(1))
        );
    }
}

#[test]
fn mixed_and_full_archives_borrow_the_exact_messages() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let [b, _] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let mut ml = [0; 1974];
    let mut slh = [0; 50];
    ML.encode_spki(&a.key, &mut ml).ok_or("ML DER")?;
    SLH.encode_spki(&b.key, &mut slh).ok_or("SLH DER")?;
    let first = archive(ML_PINS[0], &a.signature)?;
    let later = archive(SLH_PINS[0], &b.signature)?;
    let entries = [trusted(ML, &ml, FIRST)?, trusted(SLH, &slh, OTHER)?];
    let mut bytes = [first.as_slice(), later.as_slice()].concat();
    let plan = Plan::new(&entries, 2, 11_583).map_err(|_| "mixed plan")?;
    assert_eq!(plan.bytes(), 11_583);
    let batch = plan.verify(&bytes).map_err(|_| "mixed archive")?;
    let [one, two] = batch.messages() else {
        return Err("expected two messages");
    };
    assert!(core::ptr::eq(*one, bytes.get(95..209).ok_or("first")?));
    assert!(core::ptr::eq(*two, bytes.get(3613..3727).ok_or("second")?));
    assert_eq!(*one, transfer());
    assert_eq!(*two, transfer());
    bytes.rotate_left(3518);
    assert_eq!(
        check(&entries, &bytes).err(),
        Some(Error::Receipt(0, receipt::Error::Seal))
    );

    // Equal signed inputs at distinct trusted positions are separate checks.
    // Business replay protection belongs to the ledger.
    let full = (0..16)
        .map(|_| trusted(ML, &ml, FIRST))
        .collect::<Check<Vec<_>>>()?;
    let bytes = first.repeat(16);
    let batch = check(&full, &bytes).map_err(|_| "full batch")?;
    assert_eq!(batch.messages().len(), 16);
    let (rows, tail) = bytes.as_chunks::<3518>();
    assert!(tail.is_empty());
    assert_eq!(rows.len(), batch.messages().len());
    for (message, original) in batch.messages().iter().zip(rows) {
        assert!(core::ptr::eq(
            *message,
            original.get(95..209).ok_or("message")?
        ));
    }
    Ok(())
}

#[test]
fn full_commitment_pass_precedes_signatures() -> Check {
    let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let mut der = [0; 1974];
    ML.encode_spki(&a.key, &mut der).ok_or("A DER")?;
    let corpus = Corpus::load()?;
    let (body, wrong) = corpus.item(0)?;
    assert_eq!(body, &transfer());
    let mut bytes = archive(ML_PINS[0], wrong)?;
    bytes.extend(archive(ML_PINS[0], &a.signature)?);
    let entries = [trusted(ML, &der, WRONG_KEY)?, trusted(ML, &der, FIRST)?];
    assert_eq!(bytes.len(), 7036);
    for length in 0..7036 {
        assert_eq!(
            check(&entries, bytes.split_at(length).0).err(),
            Some(Error::Length)
        );
    }
    bytes.push(0);
    assert_eq!(check(&entries, &bytes).err(), Some(Error::Length));
    assert_eq!(bytes.pop(), Some(0));
    *bytes.last_mut().ok_or("tail")? ^= 1;
    assert_eq!(
        check(&entries, &bytes).err(),
        Some(Error::Receipt(1, receipt::Error::Seal))
    );
    *bytes.last_mut().ok_or("tail")? ^= 1;
    assert_eq!(
        check(&entries, &bytes).err(),
        Some(Error::Receipt(
            0,
            receipt::Error::Verification(Policy::InvalidSignature)
        ))
    );
    bytes.rotate_left(3518);
    let mut reverse = [trusted(ML, &der, FIRST)?, trusted(ML, &der, WRONG_KEY)?];
    assert_eq!(
        check(&reverse, &bytes).err(),
        Some(Error::Receipt(
            1,
            receipt::Error::Verification(Policy::InvalidSignature)
        ))
    );
    reverse[1].registration.revision += 1;
    assert_eq!(
        check(&reverse, &bytes).err(),
        Some(Error::Receipt(
            1,
            receipt::Error::Snapshot(checkpoint::Error::Binding)
        ))
    );
    Ok(())
}
