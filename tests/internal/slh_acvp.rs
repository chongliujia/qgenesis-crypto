//! S18.5. Public SLH-DSA sigVer samples, one valid and one invalid per set.

use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::slh::SlhDsa::{self, Sha2, Shake};
use crate::tests::decode_hex;

type Check<T> = Result<T, &'static str>;
const VECTORS: &str = include_str!("../vectors/slh-verify.txt");

// ACVP vsId 53. For each group the two case IDs are in [accept, reject] order.
const GROUPS: [(SlhDsa, &str, u16, [u16; 2]); 12] = [
    (Sha2(F128), "SLH-DSA-SHA2-128f", 1, [1, 2]),
    (Sha2(F192), "SLH-DSA-SHA2-192f", 3, [33, 29]),
    (Sha2(F256), "SLH-DSA-SHA2-256f", 5, [64, 57]),
    (Shake(F128), "SLH-DSA-SHAKE-128f", 7, [88, 85]),
    (Shake(F192), "SLH-DSA-SHAKE-192f", 9, [120, 114]),
    (Shake(F256), "SLH-DSA-SHAKE-256f", 11, [146, 142]),
    (Sha2(S128), "SLH-DSA-SHA2-128s", 19, [258, 254]),
    (Sha2(S192), "SLH-DSA-SHA2-192s", 21, [282, 283]),
    (Sha2(S256), "SLH-DSA-SHA2-256s", 23, [309, 310]),
    (Shake(S128), "SLH-DSA-SHAKE-128s", 25, [337, 338]),
    (Shake(S192), "SLH-DSA-SHAKE-192s", 27, [368, 365]),
    (Shake(S256), "SLH-DSA-SHAKE-256s", 29, [398, 394]),
];

fn fields(line: &str) -> Check<[&str; 9]> {
    let mut columns = line.split(' ');
    let mut row = [""; 9];
    for field in &mut row {
        *field = columns.next().ok_or("short SLH-DSA vector")?;
    }
    if columns.next().is_some() {
        return Err("extra field in SLH-DSA vector");
    }
    Ok(row)
}

// Keep the valid SHAKE-128s fixture available to the individual field tests.
pub(super) struct Valid128s {
    pub(super) pk: [u8; 32],
    pub(super) sig: [u8; 7856],
    pub(super) message: [u8; 6408],
    pub(super) ctx: [u8; 141],
}

impl Valid128s {
    pub(super) fn message(&self) -> &[u8] {
        &self.message
    }

    pub(super) fn ctx(&self) -> &[u8] {
        &self.ctx
    }
}

pub(super) fn shake128s() -> Check<Valid128s> {
    let line = VECTORS
        .lines()
        .find(|s| s.starts_with("SLH-DSA-SHAKE-128s 25 337 true true "))
        .ok_or("missing SHAKE-128s sample")?;
    let [_, _, _, _, _, ctx, pk, sig, msg] = fields(line)?;
    Ok(Valid128s {
        pk: decode_hex(pk)?,
        sig: decode_hex(sig)?,
        message: decode_hex(msg)?,
        ctx: decode_hex(ctx)?,
    })
}

fn decode<'a>(field: &str, buffer: &'a mut [u8]) -> Check<&'a [u8]> {
    let (pairs, tail) = field.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !tail.is_empty() {
        return Err("empty or odd-length hex field");
    }
    let bytes = buffer.get_mut(..pairs.len()).ok_or("oversized hex field")?;
    for (byte, pair) in bytes.iter_mut().zip(pairs) {
        let [value] = decode_hex(core::str::from_utf8(pair).map_err(|_| "invalid hex")?)?;
        *byte = value;
    }
    Ok(bytes)
}

#[test]
fn external_pure_answers() -> Check<()> {
    let mut rows = VECTORS.lines();
    // Scratch space for the largest fields in this particular corpus.
    let mut key = [0; 64];
    let mut signature = [0; 49_856];
    let mut context = [0; 255];
    let mut message = [0; 8192];
    for (set, name, group, ids) in GROUPS {
        for (id, expected) in ids.into_iter().zip([true, false]) {
            let row = rows.next().ok_or("missing SLH-DSA vector")?;
            let [label, tg, tc, nist, openssl, ctx, pk, sig, msg] = fields(row)?;
            assert_eq!(label, name);
            assert_eq!(tg.parse::<u16>(), Ok(group));
            assert_eq!(tc.parse::<u16>(), Ok(id));
            assert_eq!(nist.parse::<bool>(), Ok(expected), "NIST tcId {id}");
            assert_eq!(openssl.parse::<bool>(), Ok(expected), "OpenSSL tcId {id}");
            let actual = if id == 337 {
                let v = shake128s()?;
                set.verify(&v.pk, v.message(), v.ctx(), &v.sig)
            } else {
                let pk = decode(pk, &mut key)?;
                let sig = decode(sig, &mut signature)?;
                let msg = decode(msg, &mut message)?;
                let ctx: &[u8] = if ctx == "-" {
                    &[]
                } else {
                    decode(ctx, &mut context)?
                };
                // Reject samples also have full-length keys and signatures.
                assert!(set.decode_public_key(pk).is_some(), "tcId {id}");
                assert!(set.decode_signature(sig).is_some(), "tcId {id}");
                set.verify(pk, msg, ctx, sig)
            };
            assert_eq!(actual, Ok(expected), "tgId {group}, tcId {id}");
        }
    }
    assert!(rows.next().is_none(), "extra SLH-DSA vector");
    Ok(())
}
