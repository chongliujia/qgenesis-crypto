//! Pure ML-DSA verification against the public NIST and OpenSSL answers.

use crate::poly::MlDsa;
use crate::tests::decode_hex;
use core::str::Lines;

const CASES: &str = include_str!("../vectors/mldsa-verify.txt");
type Check<T> = Result<T, &'static str>;

fn decode<'a>(field: &str, buffer: &'a mut [u8]) -> Check<&'a [u8]> {
    let (pairs, tail) = field.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !tail.is_empty() {
        return Err("empty or odd-length hex field");
    }
    let out = buffer.get_mut(..pairs.len()).ok_or("oversized field")?;
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let [value] = decode_hex(core::str::from_utf8(pair).map_err(|_| "invalid hex")?)?;
        *byte = value;
    }
    Ok(out)
}

fn check_group<const P: usize, const S: usize>(
    rows: &mut Lines<'_>,
    set: MlDsa,
    parameter: &str,
    group: &str,
    first: usize,
    accepted: [usize; 3],
) -> Check<()> {
    // Bounds on this public corpus only. The API accepts longer messages.
    let mut message_bytes = [0; 8192];
    let mut context_bytes = [0; 255];
    for id in first..first + 15 {
        let mut fields = rows.next().ok_or("missing ACVP case")?.split(' ');
        let mut row = [""; 9];
        for column in &mut row {
            *column = fields.next().ok_or("short ACVP case")?;
        }
        assert!(fields.next().is_none(), "extra field in tcId {id}");
        let [param, tg, tc, nist, openssl, context, key, sig, msg] = row;
        assert_eq!((param, tg), (parameter, group));
        assert_eq!(tc.parse::<usize>(), Ok(id));
        let expected = accepted.contains(&id);
        assert_eq!(nist.parse::<bool>(), Ok(expected), "NIST tcId {id}");
        assert_eq!(openssl.parse::<bool>(), Ok(expected), "OpenSSL tcId {id}");

        let pk = decode_hex::<P>(key)?;
        let signature = decode_hex::<S>(sig)?;
        let message = decode(msg, &mut message_bytes)?;
        let ctx = if context == "-" {
            &[][..]
        } else {
            decode(context, &mut context_bytes)?
        };
        let actual = set.verify(&pk, message, ctx, &signature);
        assert!(actual.is_ok(), "verification error in tgId {tg}, tcId {id}");
        assert_eq!(actual.ok(), Some(expected), "tgId {tg}, tcId {id}");
    }
    Ok(())
}

#[test]
fn external_pure_answers() -> Check<()> {
    let mut rows = CASES.lines();
    check_group::<1312, 2420>(&mut rows, MlDsa::Dsa44, "44", "1", 1, [1, 3, 7])?;
    check_group::<1952, 3309>(&mut rows, MlDsa::Dsa65, "65", "3", 31, [32, 43, 44])?;
    check_group::<2592, 4627>(&mut rows, MlDsa::Dsa87, "87", "5", 61, [63, 65, 73])?;
    assert!(rows.next().is_none(), "extra ACVP case");
    Ok(())
}
