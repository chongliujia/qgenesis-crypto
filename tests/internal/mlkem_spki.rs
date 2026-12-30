//! P47. OpenSSL prefixes and raw public inputs from mlkem-exchange.md.

use super::MlKem;
use crate::tests::decode_hex;
use MlKem::{Kem512, Kem768, Kem1024};

type Check = Result<(), &'static str>;
const VECTORS: &str = include_str!("../vectors/mlkem-exchange.txt");
const H512: &str = "30820332300b06096086480165030404010382032100";
const H768: &str = "308204b2300b0609608648016503040402038204a100";
const H1024: &str = "30820632300b06096086480165030404030382062100";
const CASES: [(MlKem, usize, &str); 3] = [
    (Kem512, 822, H512),
    (Kem768, 1206, H768),
    (Kem1024, 1590, H1024),
];

fn frozen<const N: usize, const D: usize>(
    set: MlKem,
    name: &str,
    header: &str,
    row: Option<&str>,
) -> Check {
    let mut columns = row.ok_or("missing public vector")?.split(' ');
    assert_eq!(columns.next(), Some(name));
    let ek = decode_hex::<N>(columns.next().ok_or("missing public key")?)?;
    let hash = decode_hex::<32>(columns.next().ok_or("missing digest")?)?;
    assert_eq!(columns.count(), 2);
    let mut der = [0; D];
    let (prefix, body) = der.split_first_chunk_mut::<22>().ok_or("short DER")?;
    *prefix = decode_hex(header)?;
    body.copy_from_slice(&ek);

    let raw = set.prepare_encapsulation(&ek).ok_or("raw import")?;
    let wrapped = set.prepare_spki(&der).ok_or("SPKI import")?;
    for key in [raw, wrapped] {
        assert_eq!(key.hash(), &hash, "ML-KEM-{name}");
        let mut out = [0xa5; D];
        assert_eq!(key.encode_spki(&mut out), Some(()));
        assert_eq!(out, der, "ML-KEM-{name}");
    }
    assert!(set.prepare_spki(&ek).is_none());
    assert!(set.prepare_encapsulation(&der).is_none());
    for (other, len, _) in CASES {
        if len != D {
            assert!(other.prepare_spki(&der).is_none());
        }
    }
    Ok(())
}

#[test]
fn frozen_public_keys() -> Check {
    let mut rows = VECTORS.lines();
    frozen::<800, 822>(Kem512, "512", H512, rows.next())?;
    frozen::<1184, 1206>(Kem768, "768", H768, rows.next())?;
    frozen::<1568, 1590>(Kem1024, "1024", H1024, rows.next())?;
    assert_eq!(rows.next(), None);
    Ok(())
}

#[test]
fn strict_der_envelope() -> Check {
    for (set, len, header) in CASES {
        let mut bytes = [0; 1591];
        bytes[..22].copy_from_slice(&decode_hex::<22>(header)?);
        let der = bytes.get(..len).ok_or("DER length")?;
        assert!(set.prepare_spki(der).is_some());
        for n in 0..len {
            assert!(
                set.prepare_spki(der.get(..n).ok_or("truncation")?)
                    .is_none()
            );
        }
        assert!(
            set.prepare_spki(bytes.get(..=len).ok_or("extra byte")?)
                .is_none()
        );
        for offset in 0..22 {
            for bit in 0..8 {
                let mut altered = bytes;
                *altered.get_mut(offset).ok_or("prefix offset")? ^= 1 << bit;
                assert!(
                    set.prepare_spki(altered.get(..len).ok_or("DER length")?)
                        .is_none()
                );
            }
        }
    }
    // Keep the entire 800-byte payload and adjust enclosing lengths. In
    // order: non-minimal length, explicit NULL, extra OCTET STRING wrapper.
    for prefix in [
        &decode_hex::<23>("3083000332300b06096086480165030404010382032100")?[..],
        &decode_hex::<24>("30820334300d060960864801650304040105000382032100")?,
        &decode_hex::<26>("30820336300b0609608648016503040401038203250004820320")?,
    ] {
        let mut bytes = [0; 826];
        let (head, _) = bytes.split_at_mut(prefix.len());
        head.copy_from_slice(prefix);
        let der = bytes
            .get(..prefix.len() + 800)
            .ok_or("alternate encoding")?;
        assert!(Kem512.prepare_spki(der).is_none());
    }
    Ok(())
}

#[test]
fn raw_coefficients_and_seed() -> Check {
    for (set, len, header) in CASES {
        let mut bytes = [0; 1590];
        bytes[..22].copy_from_slice(&decode_hex::<22>(header)?);
        // E05: the first pair is (3328, 3327). The entire seed is unrestricted.
        bytes[22..25].copy_from_slice(&[0, 0xfd, 0xcf]);
        let der = bytes.get_mut(..len).ok_or("DER length")?;
        der.last_chunk_mut::<32>().ok_or("missing seed")?.fill(0xff);
        let key = set.prepare_spki(der).ok_or("valid public key")?;
        let mut out = [0; 1590];
        let encoded = out.get_mut(..len).ok_or("output size")?;
        assert_eq!(key.encode_spki(encoded), Some(()));
        assert_eq!(encoded, der);
        *der.get_mut(22).ok_or("first coefficient")? = 1; // 3329
        assert!(set.prepare_spki(der).is_none());
    }
    Ok(())
}

#[test]
fn rejected_exports_preserve_output() -> Check {
    for (set, len, _) in CASES {
        let raw = [0; 1568];
        let key = set
            .prepare_encapsulation(raw.get(..len - 22).ok_or("raw length")?)
            .ok_or("valid raw key")?;
        let mut out = [0xa5; 1591];
        for size in [0, 21, 22, len - 1, len + 1] {
            assert_eq!(
                key.encode_spki(out.get_mut(..size).ok_or("output size")?),
                None
            );
            assert_eq!(out, [0xa5; 1591]);
        }
    }
    Ok(())
}
