//! W67. Independent public byte counts. No workspace bytes or entropy source.

use super::{
    Error, KemOperation,
    KemOperation::{Decapsulate, Encapsulate, Generate},
    MlKem,
    MlKem::{Kem512, Kem768, Kem1024},
    Region::*,
};
use crate::{
    poly::mlkem::{
        preflight::KeyInput,
        recipient::{Record, Route, Slot},
    },
    tests::decode_hex,
};

// W67.1 totals and lengths, independent of the library's layout and sizes().
// Each row lists vector bytes, field bytes, recomputation and both output lengths.
const CASES: [(MlKem, KemOperation, [usize; 5], usize); 9] = [
    (Kem512, Generate, [8192, 128, 0, 800, 1632], 22616),
    (Kem512, Encapsulate, [8192, 96, 0, 768, 32], 20952),
    (Kem512, Decapsulate, [8192, 160, 768, 0, 32], 21016),
    (Kem768, Generate, [12288, 128, 0, 1184, 2400], 27864),
    (Kem768, Encapsulate, [12288, 96, 0, 1088, 32], 25368),
    (Kem768, Decapsulate, [12288, 160, 1088, 0, 32], 25432),
    (Kem1024, Generate, [16384, 128, 0, 1568, 3168], 33112),
    (Kem1024, Encapsulate, [16384, 96, 0, 1568, 32], 29944),
    (Kem1024, Decapsulate, [16384, 160, 1568, 0, 32], 30008),
];

#[test]
fn all_operation_ranges() -> Result<(), &'static str> {
    for (set, op, [vectors, fields, recomputed, public, private], total) in CASES {
        let plan = set.workspace(op);
        assert_eq!(plan.bytes(), total);
        assert!(total <= 64 * 1024);
        let mut next = 0;
        for (region, length) in [
            (MatrixEntry, 2048),
            (Vectors, vectors),
            (Scratch, 8192),
            (States, 400),
            (Sampling, 840),
            (PackedRow, 384),
            (Fields, fields),
            (Recomputed, recomputed),
            (PublicOutput, public),
            (PrivateOutput, private),
        ] {
            let range = plan.range(region);
            if length == 0 {
                assert_eq!(range, None);
                continue;
            }
            let span = range.ok_or("missing workspace region")?;
            assert_eq!(span.start, next);
            assert_eq!(span.start % 8, 0);
            assert_eq!(span.len(), length);
            assert!(span.end <= total);
            next = span.end;
        }
        assert_eq!(next, total);
    }
    Ok(())
}

#[test]
fn capacity_and_alignment() {
    for (set, op, _, total) in CASES {
        let layout = set.workspace(op);
        for alignment in [8, 16, 64, 1 << (usize::BITS - 1)] {
            for bytes in [0, total - 1] {
                assert_eq!(layout.check(bytes, alignment), Err(Error::Capacity));
            }
            for bytes in [total, total + 1, usize::MAX] {
                assert_eq!(layout.check(bytes, alignment), Ok(()));
            }
        }
        for alignment in [0, 1, 2, 4, 7, 9, 12, 24, usize::MAX] {
            for bytes in [0, total, usize::MAX] {
                assert_eq!(layout.check(bytes, alignment), Err(Error::Alignment));
            }
        }
    }
}

fn recipient<const K: usize>(
    row: Option<&str>,
    set: MlKem,
    name: &str,
    ciphertext: usize,
    total: usize,
) -> Result<(), &'static str> {
    let mut fields = row.ok_or("missing sample")?.split(' ');
    assert_eq!(fields.next(), Some(name));
    let key = decode_hex::<K>(fields.next().ok_or("missing key")?)?;
    let hash = decode_hex(fields.next().ok_or("missing digest")?)?;
    let route = Route {
        id: b"Bob",
        purpose: b"file",
        set,
    };
    let record = Record {
        revision: 7,
        hash,
        valid: 100..200,
        fresh_until: 120,
    };
    let mut slot = Slot::new(route, record).map_err(|_| "record")?;
    let checked = slot
        .preflight(110, route, KeyInput::Raw(&key), ciphertext, 32)
        .map_err(|_| "preflight")?;
    let layout = checked.encapsulation_workspace();
    assert_eq!(layout.bytes(), total);
    assert_eq!(layout.check(total - 1, 8), Err(Error::Capacity));
    assert_eq!(layout.check(total, 8), Ok(()));
    assert_eq!(
        layout.range(PublicOutput),
        Some(total - 32 - ciphertext..total - 32)
    );
    assert_eq!(layout.range(PrivateOutput), Some(total - 32..total));
    Ok(())
}

#[test]
fn recipient_selects_encapsulation_layout() -> Result<(), &'static str> {
    let mut rows = include_str!("../vectors/mlkem-exchange.txt").lines();
    recipient::<800>(rows.next(), Kem512, "512", 768, 20952)?;
    recipient::<1184>(rows.next(), Kem768, "768", 1088, 25368)?;
    recipient::<1568>(rows.next(), Kem1024, "1024", 1568, 29944)?;
    assert!(rows.next().is_none());
    Ok(())
}
