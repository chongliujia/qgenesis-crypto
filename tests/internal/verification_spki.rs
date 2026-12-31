//! P69. Independently specified DER headers and the public OpenSSL transfer corpus.

use super::Scheme;
use crate::poly::MlDsa::{Dsa44, Dsa65, Dsa87};
use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::slh::SlhDsa::{Sha2, Shake};
use crate::tests::decode_hex;
use crate::tests::transfer_signatures::{CONTEXT, samples, transfer};
use crate::verification::{Error, Key, KeySlot};
use Scheme::{Ml, Slh};

type Check = Result<(), &'static str>;
type Case = (Scheme, usize, &'static str);

// P69.1 in transfer-signatures.txt row order. Raw lengths come from the
// independent fixture manifest. These headers never use the library encoder.
const CASES: [Case; 15] = [
    (
        Ml(Dsa44),
        1312,
        "30820532300b06096086480165030403110382052100",
    ),
    (
        Ml(Dsa65),
        1952,
        "308207b2300b0609608648016503040312038207a100",
    ),
    (
        Ml(Dsa87),
        2592,
        "30820a32300b060960864801650304031303820a2100",
    ),
    (Slh(Sha2(S128)), 32, "3030300b0609608648016503040314032100"),
    (Slh(Sha2(F128)), 32, "3030300b0609608648016503040315032100"),
    (Slh(Sha2(S192)), 48, "3040300b0609608648016503040316033100"),
    (Slh(Sha2(F192)), 48, "3040300b0609608648016503040317033100"),
    (Slh(Sha2(S256)), 64, "3050300b0609608648016503040318034100"),
    (Slh(Sha2(F256)), 64, "3050300b0609608648016503040319034100"),
    (Slh(Shake(S128)), 32, "3030300b060960864801650304031a032100"),
    (Slh(Shake(F128)), 32, "3030300b060960864801650304031b032100"),
    (Slh(Shake(S192)), 48, "3040300b060960864801650304031c033100"),
    (Slh(Shake(F192)), 48, "3040300b060960864801650304031d033100"),
    (Slh(Shake(S256)), 64, "3050300b060960864801650304031e034100"),
    (Slh(Shake(F256)), 64, "3050300b060960864801650304031f034100"),
];

fn reference<'a>(hex: &str, raw: &[u8], bytes: &'a mut [u8]) -> Result<&'a mut [u8], &'static str> {
    let (pairs, tail) = hex.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty());
    let der = bytes
        .get_mut(..pairs.len() + raw.len())
        .ok_or("reference size")?;
    let (header, data) = der.split_at_mut(pairs.len());
    for (byte, pair) in header.iter_mut().zip(pairs) {
        let field = core::str::from_utf8(pair).map_err(|_| "header hex")?;
        let [value] = decode_hex(field)?;
        *byte = value;
    }
    data.copy_from_slice(raw);
    Ok(der)
}

fn replay<const K: usize, const S: usize>(row: usize, name: &str) -> Check {
    let &(scheme, size, hex) = CASES.get(row).ok_or("parameter set")?;
    assert_eq!(size, K);
    let body = transfer();
    let mut changed = body;
    changed[98] ^= 1;
    let [a, b] = &samples::<K, S>(row, name)?;
    for (sample, other) in [(a, b), (b, a)] {
        let mut bytes = [0; 2614];
        let der = reference(hex, &sample.key, &mut bytes)?;
        assert_eq!(scheme.spki_len(), der.len());
        let mut encoded = [0xa5; 2614];
        let out = encoded.get_mut(..der.len()).ok_or("DER buffer")?;
        assert_eq!(scheme.encode_spki(&sample.key, out), Some(()));
        assert_eq!(out, der, "{name}");

        assert!(scheme.decode_spki(&sample.key).is_none());
        let raw = scheme.decode_spki(der).ok_or("SPKI import")?;
        assert_eq!(raw, &sample.key);
        let payload = der.get(hex.len() / 2..).ok_or("DER payload")?;
        assert!(core::ptr::eq(raw, payload));
        let key = || Key {
            generation: 1,
            bytes: raw,
            valid: 10..20,
        };
        let mut slot = KeySlot::new(scheme, CONTEXT, key()).map_err(|_| "key slot")?;
        assert_eq!(
            slot.verify(10, b"QGX/TX/v2", &body, &sample.signature)
                .err(),
            Some(Error::Purpose)
        );
        let verified = slot
            .verify(10, CONTEXT, &body, &sample.signature)
            .map_err(|_| "public signature")?;
        assert!(core::ptr::eq(verified.message(), body.as_slice()));
        // Swapping the signatures in both directions exercises the same
        // key/signature pairs as the OpenSSL replay that swaps the keys.
        assert_eq!(
            slot.verify(10, CONTEXT, &body, &other.signature).err(),
            Some(Error::InvalidSignature)
        );
        assert_eq!(
            slot.verify(10, CONTEXT, &changed, &sample.signature).err(),
            Some(Error::InvalidSignature)
        );
        // Match the slot's policy so the verifier itself sees the changed context.
        let v2 = b"QGX/TX/v2";
        let mut other_slot = KeySlot::new(scheme, v2, key()).map_err(|_| "second purpose")?;
        assert_eq!(
            other_slot.verify(10, v2, &body, &sample.signature).err(),
            Some(Error::InvalidSignature)
        );
        // D80 uses the same original bytes, even when a read splits a field.
        let mut file = slot
            .begin_document(10, CONTEXT, &sample.signature, 114, 114)
            .map_err(|_| "start stream")?;
        for chunk in body.chunks(13) {
            file.update(chunk).map_err(|_| "stream fragment")?;
        }
        let result = file
            .finish()
            .map_err(|_| "stream signature")?
            .accept(&mut slot, 11)
            .map_err(|_| "document acceptance")?;
        assert_eq!(result.length(), 114);
        assert_eq!(result.generation(), 1);
        assert_eq!(
            *result.digest(),
            decode_hex::<32>("591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c")?
        );
    }
    Ok(())
}

#[test]
fn all_frozen_signatures() -> Check {
    replay::<1312, 2420>(0, "ML-DSA-44")?;
    replay::<1952, 3309>(1, "ML-DSA-65")?;
    replay::<2592, 4627>(2, "ML-DSA-87")?;
    replay::<32, 7856>(3, "SLH-DSA-SHA2-128s")?;
    replay::<32, 17_088>(4, "SLH-DSA-SHA2-128f")?;
    replay::<48, 16_224>(5, "SLH-DSA-SHA2-192s")?;
    replay::<48, 35_664>(6, "SLH-DSA-SHA2-192f")?;
    replay::<64, 29_792>(7, "SLH-DSA-SHA2-256s")?;
    replay::<64, 49_856>(8, "SLH-DSA-SHA2-256f")?;
    replay::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    replay::<32, 17_088>(10, "SLH-DSA-SHAKE-128f")?;
    replay::<48, 16_224>(11, "SLH-DSA-SHAKE-192s")?;
    replay::<48, 35_664>(12, "SLH-DSA-SHAKE-192f")?;
    replay::<64, 29_792>(13, "SLH-DSA-SHAKE-256s")?;
    replay::<64, 49_856>(14, "SLH-DSA-SHAKE-256f")
}

fn reject_alternate_encodings() -> Check {
    let slh = Slh(Sha2(S128));
    // Complete length-adjusted values with a single change in representation.
    for (scheme, size, hex) in [
        (slh, 32, "308130300b0609608648016503040314032100"), // long outer length
        (slh, 32, "3031300b060960864801650304031403812100"), // long BIT STRING length
        (slh, 32, "3032300d06096086480165030403140500032100"), // NULL parameters
        (slh, 32, "3032300b06096086480165030403140323000420"), // nested OCTET STRING
        (slh, 32, "3030300b0609608648016503040323032100"),   // HashSLH-DSA
        (
            Ml(Dsa44),
            1312,
            "3083000532300b06096086480165030403110382052100",
        ),
        (
            Ml(Dsa44),
            1312,
            "30820533300b0609608648016503040311038300052100",
        ),
        // RFC 9881 Appendix A before EID 8699.
        (
            Ml(Dsa87),
            2602,
            "30820a3c300b060960864801650304031303820a2b00",
        ),
    ] {
        let raw = [0; 2602].get(..size).ok_or("invalid example")?;
        let mut storage = [0; 2624];
        assert!(
            scheme
                .decode_spki(reference(hex, raw, &mut storage)?)
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn strict_parameter_and_der_checks() -> Check {
    for (index, (scheme, size, hex)) in CASES.into_iter().enumerate() {
        let raw = [0; 2592].get(..size).ok_or("raw key")?;
        let mut bytes = [0; 2614];
        let der = reference(hex, raw, &mut bytes)?;
        // All-zero payloads are syntactically valid. Enforce the caller's
        // choice even where the other three SLH variants share the same size.
        for (other, (candidate, _, _)) in CASES.into_iter().enumerate() {
            assert_eq!(candidate.decode_spki(der).is_some(), index == other);
        }
        for offset in 0..hex.len() / 2 {
            for bit in 0..8 {
                *der.get_mut(offset).ok_or("prefix")? ^= 1 << bit;
                assert!(scheme.decode_spki(der).is_none());
                *der.get_mut(offset).ok_or("prefix")? ^= 1 << bit;
            }
        }
    }
    reject_alternate_encodings()
}

#[test]
fn exact_lengths_and_atomic_writes() -> Check {
    for (scheme, size, hex) in CASES {
        let raw = [0xff; 2593];
        let pk = raw.get(..size).ok_or("public key")?;
        let mut bytes = [0; 2615];
        let len = reference(hex, pk, &mut bytes)?.len();
        assert_eq!(
            scheme.decode_spki(bytes.get(..len).ok_or("valid DER")?),
            Some(pk)
        );
        for n in 0..=len + 1 {
            if n != len {
                assert!(
                    scheme
                        .decode_spki(bytes.get(..n).ok_or("DER input")?)
                        .is_none()
                );
            }
        }
        let mut storage = [0xa5; 2615];
        for n in [0, len - 1, len + 1] {
            let out = storage.get_mut(..n).ok_or("output length")?;
            assert_eq!(scheme.encode_spki(pk, out), None);
            assert_eq!(storage, [0xa5; 2615]);
        }
        for n in [0, size - 1, size + 1] {
            let out = storage.get_mut(..len).ok_or("exact output")?;
            assert_eq!(
                scheme.encode_spki(raw.get(..n).ok_or("raw length")?, out),
                None
            );
            assert_eq!(storage, [0xa5; 2615]);
        }
    }
    Ok(())
}
