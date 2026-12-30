//! A01–A05. Public and synthetic inputs only. No external processes.

use super::{MlDsa, MlKem, SampleError, Sampler, matrix_reader};
use crate::tests::decode_hex;

type Check<T> = Result<T, &'static str>;

#[test]
fn parameter_dimensions_and_indices() {
    let rho = [0; 32];
    for (set, k) in [(MlKem::Kem512, 2), (MlKem::Kem768, 3), (MlKem::Kem1024, 4)] {
        for row in 0..k {
            for col in 0..k {
                assert!(set.matrix_entry(&rho, row, col).is_ok());
            }
        }
        for invalid in [k, 256, usize::MAX] {
            for (r, c) in [(invalid, 0), (0, invalid)] {
                assert_eq!(set.matrix_entry(&rho, r, c).err(), Some(SampleError::Index));
            }
        }
    }
    for (set, rows, cols) in [
        (MlDsa::Dsa44, 4, 4),
        (MlDsa::Dsa65, 6, 5),
        (MlDsa::Dsa87, 8, 7),
    ] {
        for row in 0..rows {
            for col in 0..cols {
                assert!(set.matrix_entry(&rho, row, col).is_ok());
            }
        }
        for (r, c) in [
            (rows, 0),
            (0, cols),
            (256, 0),
            (0, 256),
            (0, usize::MAX),
            (usize::MAX, 0),
        ] {
            assert_eq!(set.matrix_entry(&rho, r, c).err(), Some(SampleError::Index));
        }
    }
}

#[test]
fn candidate_boundaries() {
    // Pack independent integer candidates, then check both sides of every
    // 12-bit value, including the shared nibbles and both rejection cases.
    let kem = |n| (n < 3329).then_some(n);
    for a in 0..4096_i64 {
        for b in [0, 1, 3328, 3329, 4095, 4095 - a] {
            let [x, y, z, ..] = (a + 4096 * b).to_le_bytes();
            assert_eq!(Sampler::Kem.candidates([x, y, z]), [kem(a), kem(b)]);
        }
    }
    for value in [
        0,
        1,
        255,
        256,
        65_535,
        65_536,
        8_380_416,
        8_380_417,
        8_388_607_i64,
    ] {
        let [x, y, z, ..] = value.to_le_bytes();
        for top in [z, z + 128] {
            let accepted = (value < 8_380_417).then_some(value);
            assert_eq!(Sampler::Dsa.candidates([x, y, top]), [accepted, None]);
        }
    }
    assert_eq!(
        Sampler::Kem.candidates([0x11, 0x9e, 0x3b]),
        [None, Some(953)]
    );
    assert_eq!(
        Sampler::Dsa.candidates([0x11, 0x9e, 0x3b]),
        [Some(3_907_089), None]
    );
}

// Count reads separately from writes. Every excess read fails the test.
fn synthetic(
    sampler: Sampler,
    limit: usize,
    draw: impl Fn(usize) -> [u8; 3],
) -> Result<[i64; 256], SampleError> {
    let mut n = 0;
    let result = sampler.sample(|bytes| {
        n += 1;
        assert!(n <= limit);
        *bytes = draw(n);
    });
    assert_eq!(n, limit);
    result
}

#[test]
fn draw_limits_and_partial_groups() -> Check<()> {
    // All-ones triples are rejected by both rules. A final accepted
    // candidate may arrive on the very last permitted draw.
    for (sampler, limit, valid) in [(Sampler::Kem, 280, 128), (Sampler::Dsa, 298, 256)] {
        let full = synthetic(sampler, limit, |i| {
            if i <= limit - valid { [255; 3] } else { [0; 3] }
        });
        assert_eq!(full, Ok([0; 256]));
        let rejected = synthetic(sampler, limit, |_| [255; 3]);
        assert_eq!(rejected, Err(SampleError::Limit));
    }
    let dsa = synthetic(
        Sampler::Dsa,
        298,
        |i| if i <= 255 { [0; 3] } else { [255; 3] },
    );
    assert_eq!(dsa, Err(SampleError::Limit));
    // 127 full pairs and one half pair produce only 255 valid entries.
    let kem = synthetic(Sampler::Kem, 280, |i| match i {
        1..=127 => [0; 3],
        128 => [1, 0xf0, 0xff],
        _ => [255; 3],
    });
    assert_eq!(kem, Err(SampleError::Limit));

    let last = synthetic(Sampler::Kem, 129, |i| match i {
        1..=127 => [0; 3],
        128 => [0xff, 0x1f, 0], // reject 4095 and keep 1
        _ => [2, 0x30, 0],      // keep 2 and stop before 3
    })
    .map_err(|_| "final pair rejected")?;
    assert_eq!(&last[..254], &[0; 254]);
    assert_eq!(&last[254..], &[1, 2]);
    Ok(())
}

#[test]
fn frozen_matrix_entries() -> Check<()> {
    let mut lines = include_str!("../vectors/public-matrix.txt").lines();
    let rho = decode_hex("9c591599ca02decc2d290d8bef7817b8efd455f2f28c029e423d04f61269f142")?;
    for (q, r, c, draws) in [
        (3329, 2, 3, 156),
        (3329, 3, 2, 170),
        (8_380_417, 2, 3, 256),
        (8_380_417, 3, 2, 257),
        (8_380_417, 1, 1, 258),
    ] {
        let mut fields = lines.next().ok_or("missing matrix entry")?.split(' ');
        assert_eq!(fields.next().ok_or("q")?.parse(), Ok(q));
        assert_eq!(fields.next().ok_or("row")?.parse(), Ok(r));
        assert_eq!(fields.next().ok_or("column")?.parse(), Ok(c));
        assert_eq!(decode_hex::<32>(fields.next().ok_or("seed")?)?, rho);
        let first = decode_hex::<168>(fields.next().ok_or("prefix")?)?;
        assert_eq!(fields.next().ok_or("draws")?.parse(), Ok(draws));
        let mut expected = [0; 256];
        for value in &mut expected {
            *value = fields
                .next()
                .ok_or("missing entry")?
                .parse()
                .map_err(|_| "bad value")?;
            assert!((0..q).contains(value));
        }
        assert!(fields.next().is_none());

        let (sampler, actual) = if q == 3329 {
            let result = MlKem::Kem1024
                .matrix_entry(&rho, r, c)
                .map_err(|_| "KEM sample")?;
            (Sampler::Kem, result.0)
        } else {
            let result = MlDsa::Dsa65
                .matrix_entry(&rho, r, c)
                .map_err(|_| "DSA sample")?;
            (Sampler::Dsa, result.0)
        };
        assert_eq!(actual, expected, "q={q}, ({r},{c})");
        let mut reader = matrix_reader(&rho, r, c, (4, 4)).map_err(|_| "reader")?;
        let mut consumed = 0;
        let mut prefix = first.as_chunks::<3>().0.iter();
        let result = sampler.sample(|bytes| {
            reader.read(bytes);
            if let Some(chunk) = prefix.next() {
                assert_eq!(bytes, chunk);
            }
            consumed += 1;
        });
        assert_eq!(consumed, draws);
        assert_eq!(prefix.len(), 0);
        assert_eq!(result, Ok(expected));
    }
    assert!(lines.next().is_none());
    Ok(())
}
