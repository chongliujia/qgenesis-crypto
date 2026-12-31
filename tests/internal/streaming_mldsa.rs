//! Pure ML-DSA on public NIST cases and OpenSSL transfer fixtures.

use super::{MlDsa, Verification, VerifyError, squeeze64};
use crate::tests::decode_hex;
use crate::tests::transfer_signatures::{CONTEXT, Sample, samples, transfer};

const ACVP: &str = include_str!("../vectors/mldsa-verify.txt");
type Check<T> = Result<T, &'static str>;

fn fields(row: &str) -> Check<[&str; 9]> {
    let mut iter = row.split(' ');
    let mut columns = [""; 9];
    for field in &mut columns {
        *field = iter.next().ok_or("missing ACVP column")?;
    }
    assert!(iter.next().is_none());
    Ok(columns)
}

fn decode<'a>(hex: &str, buffer: &'a mut [u8]) -> Check<&'a [u8]> {
    let (pairs, tail) = hex.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !tail.is_empty() {
        return Err("bad hex length");
    }
    let bytes = buffer.get_mut(..pairs.len()).ok_or("oversize fixture")?;
    for (byte, digits) in bytes.iter_mut().zip(pairs) {
        let [value] = decode_hex(core::str::from_utf8(digits).map_err(|_| "non-ASCII")?)?;
        *byte = value;
    }
    Ok(bytes)
}

fn acvp_case<const K: usize, const S: usize>(
    set: MlDsa,
    row: [&str; 9],
    id: usize,
    expected: bool,
) -> Check<()> {
    let [_, _, tc, nist, openssl, ctx, pk, sig, msg] = row;
    assert_eq!(tc.parse::<usize>(), Ok(id));
    assert_eq!(nist.parse::<bool>(), Ok(expected));
    assert_eq!(openssl.parse::<bool>(), Ok(expected));
    let key = decode_hex::<K>(pk)?;
    let signature = decode_hex::<S>(sig)?;
    let start = {
        let mut scratch = [0; 255];
        let context = if ctx == "-" {
            &[]
        } else {
            decode(ctx, &mut scratch)?
        };
        set.start_verify(&key, context, &signature)
            .map_err(|_| "start error")?
    };
    let Some(mut state) = start else {
        assert!(!expected, "premature rejection of tcId {id}");
        return Ok(());
    };
    // A fresh 137-byte buffer on each call. The rate is 136 bytes.
    for chunk in msg.as_bytes().chunks(2 * 137) {
        let mut scratch = [0; 137];
        let hex = core::str::from_utf8(chunk).map_err(|_| "bad ACVP message")?;
        assert_eq!(state.update(decode(hex, &mut scratch)?), Ok(()));
        assert_eq!(state.update(&[]), Ok(()));
    }
    assert_eq!(state.finish(), Ok(expected), "tcId {id}");
    Ok(())
}

#[test]
fn external_pure_streams() -> Check<()> {
    let mut rows = ACVP.lines();
    for id in (1..=15).chain(31..=45).chain(61..=75) {
        let row = fields(rows.next().ok_or("missing NIST row")?)?;
        let expected = matches!(id, 1 | 3 | 7 | 32 | 43 | 44 | 63 | 65 | 73);
        match (id, row[0], row[1]) {
            (1..=15, "44", "1") => acvp_case::<1312, 2420>(MlDsa::Dsa44, row, id, expected)?,
            (31..=45, "65", "3") => acvp_case::<1952, 3309>(MlDsa::Dsa65, row, id, expected)?,
            (61..=75, "87", "5") => acvp_case::<2592, 4627>(MlDsa::Dsa87, row, id, expected)?,
            _ => return Err("unexpected NIST group"),
        }
    }
    assert!(rows.next().is_none());
    Ok(())
}

fn begin<'a>(set: MlDsa, key: &'a [u8], ctx: &[u8], sig: &'a [u8]) -> Check<Verification<'a>> {
    set.start_verify(key, ctx, sig)
        .map_err(|_| "start error")?
        .ok_or("early rejection")
}

fn check_transfer<const K: usize, const S: usize>(
    set: MlDsa,
    pair: &[Sample<K, S>; 2],
) -> Check<()> {
    let body = transfer();
    for sample in pair {
        let mut state = begin(set, &sample.key, CONTEXT, &sample.signature)?;
        assert_eq!(state.update(&[]), Ok(()));
        for byte in body {
            assert_eq!(state.update(&[byte]), Ok(()));
        }
        assert_eq!(state.update(&[]), Ok(()));
        assert_eq!(state.finish(), Ok(true));
    }
    let Sample { key, signature } = &pair[0];
    // tr and the context occupy 75 bytes, leaving 61 bytes before the first permutation.
    for cut in [60, 61, 62] {
        let (head, tail) = body.split_at(cut);
        let mut state = begin(set, key, CONTEXT, signature)?;
        assert_eq!(state.update(head), Ok(()));
        assert_eq!(state.update(&[]), Ok(()));
        assert_eq!(state.update(tail), Ok(()));
        assert_eq!(state.finish(), Ok(true));
    }

    reject_edits(set, key, signature)
}

fn reject_edits(set: MlDsa, key: &[u8], signature: &[u8]) -> Check<()> {
    let body = transfer();
    let (head, tail) = body.split_at(61);
    let mut changed = body;
    changed[98] ^= 1;
    for parts in [
        &[tail, head][..],
        &[head],
        &[head, tail, tail],
        &[&changed],
        &[],
    ] {
        let mut state = begin(set, key, CONTEXT, signature)?;
        for part in parts {
            assert_eq!(state.update(part), Ok(()));
        }
        assert_eq!(state.finish(), Ok(false));
    }
    for ctx in [&[][..], &[0; 255]] {
        let mut state = begin(set, key, ctx, signature)?;
        assert_eq!(state.update(&body), Ok(()));
        assert_eq!(state.finish(), Ok(false));
    }
    Ok(())
}

#[test]
fn transfer_fragments_and_mutations() -> Check<()> {
    check_transfer(MlDsa::Dsa44, &samples::<1312, 2420>(0, "ML-DSA-44")?)?;
    check_transfer(MlDsa::Dsa65, &samples::<1952, 3309>(1, "ML-DSA-65")?)?;
    check_transfer(MlDsa::Dsa87, &samples::<2592, 4627>(2, "ML-DSA-87")?)
}

#[test]
fn early_rejections() -> Check<()> {
    let [Sample { key, signature }, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let set = MlDsa::Dsa65;
    let mut invalid_hints = signature;
    invalid_hints[3308] = 255;
    let mut invalid_z = signature;
    // The first packed 20-bit coefficient is zero, decoding to gamma1.
    invalid_z[48..51].fill(0);
    assert!(
        set.decode_signature(&invalid_z)
            .is_some_and(|s| !s.accepts_z_norm())
    );

    let reject = |pk: &[u8], ctx: &[u8], sig: &[u8]| {
        assert!(matches!(set.start_verify(pk, ctx, sig), Ok(None)));
        assert_eq!(set.verify(pk, &transfer(), ctx, sig), Ok(false));
    };
    reject(&key[..1951], CONTEXT, &signature);
    reject(&[0; 1953], CONTEXT, &signature);
    reject(&key, CONTEXT, &signature[..3308]);
    reject(&key, CONTEXT, &[0; 3310]);
    reject(&key, CONTEXT, &invalid_hints);
    reject(&key, CONTEXT, &invalid_z);
    reject(&key, &[0; 256], &signature);
    assert!(matches!(
        MlDsa::Dsa44.start_verify(&key, CONTEXT, &signature),
        Ok(None)
    ));
    // The challenge is well formed, but only the final comparison can reject it.
    let mut wrong_challenge = signature;
    wrong_challenge[0] ^= 1;
    let mut state = begin(set, &key, CONTEXT, &wrong_challenge)?;
    assert_eq!(state.update(&transfer()), Ok(()));
    assert_eq!(state.finish(), Ok(false));

    // Only this child test can invalidate a decoded view. A computation error
    // must remain distinguishable from the ordinary mismatch above.
    let mut broken = begin(set, &key, CONTEXT, &signature)?;
    assert_eq!(broken.update(&transfer()), Ok(()));
    broken.key.packed_t1 = &[];
    assert_eq!(broken.finish(), Err(VerifyError::Invariant));
    Ok(())
}

#[test]
fn independent_representatives() -> Check<()> {
    let ["65", "3", "44", "true", "true", "c8439427f7", pk, sig, msg] =
        fields(ACVP.lines().nth(28).ok_or("missing tcId 44")?)?
    else {
        return Err("unexpected tcId 44");
    };
    let key = decode_hex::<1952>(pk)?;
    let signature = decode_hex::<3309>(sig)?;
    let context = decode_hex::<5>("c8439427f7")?;
    let message = decode_hex::<565>(msg)?;

    // OpenSSL 3.5.9 SHAKE256 over the prefix and n message bytes, spec M78.3.
    for (n, expected) in [
        (
            0,
            "bc362d56a2ff1b42f057a171952b5ec5503ffc46d3e2c04974f78169fb76d9ea\
             21c13efd3cafdb0bf54ef2afd0ca9cb2f1e4ef300ccd041169e62eed32ff025e",
        ),
        (
            64,
            "91c795a5601be85311553eaa18c00f64526a3e412c341811205d6bdbf8ca47ab\
             5747fa0acd48e13fba2491179cd61afc12853a3e1259afda6f1171d4a13c96c8",
        ),
        (
            65,
            "36ba8dab509f02247d800b085eade5b62166135694fdbf13c8da21f2f5c8a9b5\
             5eea990a2f3f738ce7901273eaec27a7844ccd6745236e51c7a66a5bfd9f96a5",
        ),
        (
            66,
            "87f86a20daba7fe279577e0c5ca326e9fe76ac88ce432f1580fca817cd074ded\
             2af48383af34a7ae11218eb41ffb026308eb14196acd570dd7e46450d8dca7cb",
        ),
        (
            565,
            "ac2816ae7ba33da25c2b5ba1efb4e3b6cea2e4fc46b85187bdd60f4439ea1bd2\
               ea978828790da6941a1a7abb59e3952b81f3c1fe74395334922f257599a1fcbf",
        ),
    ] {
        let mut state = begin(MlDsa::Dsa65, &key, &context, &signature)?;
        for &byte in message.get(..n).ok_or("prefix beyond tcId 44")? {
            assert_eq!(state.update(&[byte]), Ok(()));
        }
        assert_eq!(squeeze64(state.message), decode_hex(expected)?, "n = {n}");
    }
    Ok(())
}
