//! Chapter 019. Hand-calculated bytes and a separate bit-oriented encoder.

use super::{EncapsulationKey, MlKem};

type Check = Result<(), &'static str>;
const FORMATS: [(MlKem, usize, usize); 3] = [
    (MlKem::Kem512, 2, 800),
    (MlKem::Kem768, 3, 1184),
    (MlKem::Kem1024, 4, 1568),
];

fn frozen() -> [u8; 800] {
    let mut ek = [0; 800];
    ek[..3].copy_from_slice(&[0x00, 0xfd, 0xcf]);
    ek[381..387].copy_from_slice(&[0x00, 0xf1, 0x00, 0x2a, 0xf0, 0x1f]);
    ek[765..768].copy_from_slice(&[0x01, 0x00, 0x80]);
    for (byte, value) in ek[768..].iter_mut().zip(0_u8..32) {
        *byte = value;
    }
    ek
}

#[test]
fn frozen_pairs_and_bit_changes() -> Check {
    let ek = frozen();
    let key = MlKem::Kem512
        .decode_encapsulation_key(&ek)
        .ok_or("fixture")?;
    let first = key.t_hat(0).ok_or("missing row 0")?;
    let second = key.t_hat(1).ok_or("missing row 1")?;
    assert_eq!(&first[..2], &[3328, 3327]);
    assert_eq!(&first[254..], &[256, 15]);
    assert_eq!(&second[..2], &[42, 511]);
    assert_eq!(&second[254..], &[1, 2048]);
    assert_eq!(key.rho(), &ek[768..]);
    let mut out = [0xaa; 800];
    assert_eq!(key.encode_into(&mut out), Some(()));
    assert_eq!(out, ek);

    // Every bit in the first triple affects exactly one of its two fields.
    for bit in 0..24 {
        let mut changed = ek;
        *changed.get_mut(bit / 8).ok_or("bad offset")? ^= 1 << (bit % 8);
        let mut expected = first;
        *expected.get_mut(bit / 12).ok_or("bad field")? ^= 1 << (bit % 12);
        let candidate = MlKem::Kem512.decode_encapsulation_key(&changed);
        if expected[0] >= 3329 || expected[1] >= 3329 {
            assert!(candidate.is_none(), "bit {bit}");
        } else {
            let valid = candidate.ok_or("rejected valid change")?;
            assert_eq!(valid.t_hat(0), Some(expected));
            assert_eq!(valid.t_hat(1), Some(second));
            assert_eq!(valid.encode_into(&mut out), Some(()));
            assert_eq!(out, changed);
        }
    }
    Ok(())
}

#[test]
fn lengths_indices_and_seed() -> Check {
    for (set, k, len) in FORMATS {
        let mut input = [0; 1569];
        for size in [0, 31, 32, len - 1, len + 1, 800, 1184, 1568] {
            let bytes = input.get(..size).ok_or("bad length")?;
            assert_eq!(set.decode_encapsulation_key(bytes).is_some(), size == len);
        }
        let ek = input.get_mut(..len).ok_or("bad fixture")?;
        ek.last_chunk_mut::<32>().ok_or("short seed")?.fill(255);
        let key = set.decode_encapsulation_key(ek).ok_or("rejected seed")?;
        assert_eq!(key.rho(), &[255; 32]);
        assert!(core::ptr::eq(
            key.rho(),
            ek.last_chunk::<32>().ok_or("seed")?
        ));
        assert_eq!(key.t_hat(k - 1), Some([0; 256]));
        assert_eq!(key.t_hat(k), None);
        assert_eq!(key.t_hat(usize::MAX), None);
    }
    Ok(())
}

// FIPS 203 Algorithm 5, with 12 raw bits even for deliberately invalid inputs.
fn write_field(bytes: &mut [u8], field: usize, mut value: i64) -> Check {
    assert!((0..4096).contains(&value));
    for pos in 12 * field..12 * (field + 1) {
        let byte = bytes.get_mut(pos / 8).ok_or("field out of range")?;
        let mask = 1 << (pos % 8);
        if value % 2 == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
        value /= 2;
    }
    Ok(())
}

#[test]
fn all_twelve_bit_values() -> Check {
    for lane in [0, 1] {
        let mut input = [0; 800];
        for value in 0..4096 {
            write_field(&mut input, lane, value)?;
            let key = MlKem::Kem512.decode_encapsulation_key(&input);
            if value < 3329 {
                let row = key.and_then(|k| k.t_hat(0)).ok_or("valid field")?;
                assert_eq!(row.get(lane), Some(&value));
            } else {
                assert!(key.is_none(), "field {lane}, value {value}");
            }
        }
    }
    Ok(())
}

#[test]
fn independent_rows_and_roundtrip() -> Check {
    for (set, k, len) in FORMATS {
        let mut input = [0; 1568];
        let ek = input.get_mut(..len).ok_or("input size")?;
        let mut expected = [[0; 256]; 4];
        for (i, value) in expected.iter_mut().take(k).flatten().enumerate() {
            *value = (123 + 431 * i64::try_from(i).map_err(|_| "index")?) % 3329;
            write_field(ek, i, *value)?;
        }
        ek.last_chunk_mut::<32>().ok_or("seed")?.fill(0x81);
        let key = set.decode_encapsulation_key(ek).ok_or("valid key")?;
        for (i, row) in expected.iter().take(k).enumerate() {
            assert_eq!(key.t_hat(i).as_ref(), Some(row));
        }
        let mut buffer = [0xa5; 1570];
        let dest = buffer.get_mut(1..=len).ok_or("output size")?;
        assert_eq!(key.encode_into(dest), Some(()));
        assert_eq!(dest, ek);
        assert_eq!(buffer[0], 0xa5);
        assert_eq!(buffer.get(len + 1), Some(&0xa5));
        // Exactly 3329 must be rejected at every position in every row.
        for i in 0..k * 256 {
            let mut bad = input;
            write_field(&mut bad, i, 3329)?;
            assert!(
                set.decode_encapsulation_key(bad.get(..len).ok_or("bad size")?)
                    .is_none()
            );
        }
    }
    Ok(())
}

#[test]
fn failed_encoding_preserves_output() -> Check {
    let input = [0; 1568];
    for (set, _, len) in FORMATS {
        let key = set
            .decode_encapsulation_key(input.get(..len).ok_or("size")?)
            .ok_or("key")?;
        let mut out = [0xa5; 1569];
        for size in [0, len - 1, len + 1] {
            assert_eq!(key.encode_into(out.get_mut(..size).ok_or("size")?), None);
            assert_eq!(out, [0xa5; 1569]);
        }
    }

    // Internal fault fixture. The public parser can never construct this view.
    // The second row fails after a valid first row has already been encoded.
    let malformed = EncapsulationKey {
        rows: &[[0; 384], [255; 384]],
        rho: &[0; 32],
    };
    let mut out = [0xa5; 800];
    assert_eq!(malformed.encode_into(&mut out), None);
    assert_eq!(out, [0xa5; 800]);
    Ok(())
}
