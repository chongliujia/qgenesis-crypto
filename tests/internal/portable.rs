//! P87. Target-width arithmetic and public data only, with no host services.

use super::{
    decode_hex,
    transfer_signatures::{CONTEXT, samples, transfer},
};
use crate::{
    poly::{
        MlDsa::Dsa65,
        mlkem::workspace::{Error as Workspace, Region::*},
        ntt::matrix::MlKem::{Kem512, Kem768, Kem1024},
    },
    requests::{
        Error as Request, Field,
        KemOperation::{Decapsulate, Encapsulate, Generate},
        Plan,
        readiness::{Error as Readiness, Generation, Source},
    },
    sha3::sha3_256,
    verification::{Error, Key, KeySlot, Scheme},
};
use core::mem::{size_of, size_of_val};

type Check = Result<(), &'static str>;
const HIGH: u64 = 1 << 32;

#[test]
fn target_width_and_workspace() -> Check {
    // Observe the target's pointer layout, independently of the runner's host.
    let pointer_bytes = size_of::<*const u8>();
    #[cfg(target_arch = "wasm32")]
    assert_eq!(pointer_bytes, 4);
    assert_eq!(size_of::<usize>(), pointer_bytes);
    let (signed_end, unsigned_end) = match pointer_bytes {
        4 => (1_u128 << 31, 1_u128 << 32),
        8 => (1_u128 << 63, 1_u128 << 64),
        _ => return Err("P87 requires 32-bit or 64-bit pointers"),
    };
    assert_eq!(isize::try_from(signed_end - 1), Ok(isize::MAX));
    assert!(isize::try_from(signed_end).is_err());
    assert_eq!(usize::try_from(unsigned_end - 1), Ok(usize::MAX));
    assert!(usize::try_from(unsigned_end).is_err());
    let top = usize::try_from(signed_end).map_err(|_| "highest alignment bit")?;

    // W67.1 totals are independent of the pointer width and the supplied capacity.
    for (set, sizes) in [
        (Kem512, [22_616, 20_952, 21_016]),
        (Kem768, [27_864, 25_368, 25_432]),
        (Kem1024, [33_112, 29_944, 30_008]),
    ] {
        for (op, total) in [Generate, Encapsulate, Decapsulate].into_iter().zip(sizes) {
            let layout = set.workspace(op);
            assert_eq!(layout.bytes(), total);
            assert_eq!(layout.check(total - 1, 8), Err(Workspace::Capacity));
            assert_eq!(layout.check(total, 8), Ok(()));
            assert_eq!(layout.check(usize::MAX, top), Ok(()));
            assert_eq!(layout.check(top, 8), Ok(()));
            assert_eq!(
                layout.check(usize::MAX, usize::MAX),
                Err(Workspace::Alignment)
            );
        }
    }
    let largest = Kem1024.workspace(Generate);
    for (region, expected) in [
        (MatrixEntry, 0..2048),
        (Vectors, 2048..18_432),
        (Scratch, 18_432..26_624),
        (States, 26_624..27_024),
        (Sampling, 27_024..27_864),
        (PackedRow, 27_864..28_248),
        (Fields, 28_248..28_376),
        (PublicOutput, 28_376..29_944),
        (PrivateOutput, 29_944..33_112),
    ] {
        assert_eq!(largest.range(region), Some(expected));
    }
    assert_eq!(largest.range(Recomputed), None);
    Ok(())
}

#[test]
fn public_request_budgets() {
    let current = Generation {
        provider: HIGH + 3,
        process: HIGH + 7,
    };
    let generate = Plan::kem(Kem1024, Generate);
    let encapsulate = Plan::kem(Kem1024, Encapsulate);
    let top = 1_usize << (usize::BITS - 1);
    for (count, bytes) in [(1, top), (top, 63), (2, 63)] {
        let mut source = Source::initialized(current, 256, count, bytes);
        let mut calls = 0;
        let result = generate.check_source(current, Some(&mut source), |_, n| {
            calls += 1;
            Some(n)
        });
        assert_eq!(result, Err(Readiness::Budget));
        assert_eq!(calls, 0);
        // Even when byte validation fails second, the smaller plan still fits.
        let result = encapsulate.check_source(current, Some(&mut source), |field, n| {
            assert_eq!((field, n), (Field::KemM, 32));
            calls += 1;
            Some(n)
        });
        assert_eq!(result, Ok(()));
        assert_eq!(calls, 1);
    }

    let mut source = Source::initialized(current, 256, top, top);
    let mut expected = [Field::KemD, Field::KemZ].into_iter();
    let result = generate.check_source(current, Some(&mut source), |field, n| {
        assert_eq!((Some(field), n), (expected.next(), 32));
        Some(n)
    });
    assert_eq!(result, Ok(()));
    assert_eq!(expected.next(), None);
    let mut calls = 0;
    let result = generate.check_source(current, Some(&mut source), |_, _| {
        calls += 1;
        Some(usize::MAX)
    });
    assert_eq!(result, Err(Readiness::Plan(Request::Count)));
    assert_eq!(calls, 1);
    let mut stale = Source::initialized(
        Generation {
            process: 7,
            ..current
        },
        256,
        top,
        top,
    );
    let mut report = |_: Field, n| {
        calls += 1;
        Some(n)
    };
    assert_eq!(
        generate.check_source(current, Some(&mut stale), &mut report),
        Err(Readiness::Stale)
    );
    for failed in [&mut source, &mut stale] {
        assert_eq!(
            generate.check_source(current, Some(failed), &mut report),
            Err(Readiness::Unavailable)
        );
    }
    assert_eq!(calls, 1);
}

#[test]
fn wide_document_lengths() -> Check {
    let body = transfer();
    let id = decode_hex::<32>("591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c")?;
    assert_eq!(sha3_256(&body), id);
    let [sample, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let key = Key {
        bytes: &sample.key,
        generation: HIGH + 4,
        valid: HIGH + 10..HIGH + 30,
    };
    let mut slot = KeySlot::new(Scheme::Ml(Dsa65), CONTEXT, key).map_err(|_| "register")?;
    let sig = &sample.signature;
    let start = HIGH + 10;
    let wide = HIGH + 114;
    assert_eq!(
        slot.begin_document(start, CONTEXT, sig, wide, 114).err(),
        Some(Error::DocumentLimit)
    );
    // The low 32 bits equal the length of a correctly signed body.
    let mut short = slot
        .begin_document(start, CONTEXT, sig, wide, wide)
        .map_err(|_| "wide declaration")?;
    assert_eq!(short.update(&body), Ok(()));
    assert_eq!(short.finish().err(), Some(Error::DocumentLength));
    assert_eq!(
        slot.begin_document(10, CONTEXT, sig, 114, 114).err(),
        Some(Error::ClockRollback)
    );

    let mut doc = slot
        .begin_document(start, CONTEXT, sig, 114, 114)
        .map_err(|_| "exact declaration")?;
    assert!(size_of_val(&doc) <= 1024);
    for part in body.chunks(19) {
        assert_eq!(doc.update(part), Ok(()));
    }
    let pending = doc.finish().map_err(|_| "signature")?;
    assert!(size_of_val(&pending) <= 192);
    let mut copy = pending.readback();
    assert!(size_of_val(&copy) <= 448);
    for part in body.chunks(17) {
        assert_eq!(copy.update(part), Ok(()));
    }
    let matched = copy.finish().map_err(|_| "readback")?;
    assert!(size_of_val(&matched) <= 192);
    let receipt = matched.accept(&mut slot, HIGH + 29).map_err(|_| "accept")?;
    assert!(size_of_val(&receipt) <= 64);
    assert_eq!(receipt.length(), 114);
    assert_eq!(receipt.generation(), HIGH + 4);
    assert_eq!(*receipt.digest(), id);
    Ok(())
}
