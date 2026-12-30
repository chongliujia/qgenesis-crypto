//! Public interoperability fixtures from external OpenSSL signers.

use super::decode_hex;
use crate::poly::MlDsa::{self, Dsa44, Dsa65, Dsa87};
use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::slh::SlhDsa::{self, Sha2, Shake};
use Scheme::{Ml, Slh};

type Check<T> = Result<T, &'static str>;
const VECTORS: &str = include_str!("../vectors/transfer-signatures.txt");
pub(crate) const CONTEXT: &[u8] = b"QGX/TX/v1";

// Independently encode the public transfer in spec 039 F01. The context travels
// separately, and no digest, envelope or transport bytes enter the message.
pub(crate) fn transfer() -> [u8; 114] {
    let mut body = [0; 114];
    body[0] = 1;
    body[2..34].fill(0x11);
    body[34..66].fill(0x22);
    body[66..98].fill(0x33);
    body[98..106].copy_from_slice(&1250_u64.to_le_bytes());
    body[106..].copy_from_slice(&7_u64.to_le_bytes());
    body
}

pub(crate) struct Sample<const K: usize, const S: usize> {
    pub(crate) key: [u8; K],
    pub(crate) signature: [u8; S],
}

pub(crate) fn samples<const K: usize, const S: usize>(
    index: usize,
    name: &str,
) -> Check<[Sample<K, S>; 2]> {
    let row = VECTORS.lines().nth(index).ok_or("missing transfer row")?;
    let mut fields = row.split(' ');
    assert_eq!(fields.next(), Some(name));
    let mut read = || -> Check<Sample<K, S>> {
        Ok(Sample {
            key: decode_hex(fields.next().ok_or("missing public key")?)?,
            signature: decode_hex(fields.next().ok_or("missing signature")?)?,
        })
    };
    let pair = [read()?, read()?];
    assert!(fields.next().is_none(), "{name}: extra field");
    assert!(pair[0].key != pair[1].key, "{name}: reused public key");
    Ok(pair)
}

#[derive(Clone, Copy)]
enum Scheme {
    Ml(MlDsa),
    Slh(SlhDsa),
}

impl Scheme {
    fn verify(self, key: &[u8], body: &[u8], ctx: &[u8], sig: &[u8]) -> Check<bool> {
        match self {
            Ml(set) => set
                .verify(key, body, ctx, sig)
                .map_err(|_| "ML-DSA execution error"),
            Slh(set) => set
                .verify(key, body, ctx, sig)
                .map_err(|_| "SLH-DSA execution error"),
        }
    }

    fn check<const K: usize, const S: usize>(self, index: usize, name: &str) -> Check<()> {
        let pair = samples::<K, S>(index, name)?;
        for (mode, sample) in ["default", "deterministic"].into_iter().zip(&pair) {
            assert_eq!(
                self.verify(&sample.key, &transfer(), CONTEXT, &sample.signature),
                Ok(true),
                "{name}: {mode}"
            );
        }
        Ok(())
    }
}

#[test]
fn ml_dsa_modes() -> Check<()> {
    Ml(Dsa44).check::<1312, 2420>(0, "ML-DSA-44")?;
    Ml(Dsa65).check::<1952, 3309>(1, "ML-DSA-65")?;
    Ml(Dsa87).check::<2592, 4627>(2, "ML-DSA-87")
}

#[test]
fn slh_dsa_modes() -> Check<()> {
    assert_eq!(VECTORS.lines().count(), 15);
    Slh(Sha2(S128)).check::<32, 7856>(3, "SLH-DSA-SHA2-128s")?;
    Slh(Sha2(F128)).check::<32, 17_088>(4, "SLH-DSA-SHA2-128f")?;
    Slh(Sha2(S192)).check::<48, 16_224>(5, "SLH-DSA-SHA2-192s")?;
    Slh(Sha2(F192)).check::<48, 35_664>(6, "SLH-DSA-SHA2-192f")?;
    Slh(Sha2(S256)).check::<64, 29_792>(7, "SLH-DSA-SHA2-256s")?;
    Slh(Sha2(F256)).check::<64, 49_856>(8, "SLH-DSA-SHA2-256f")?;
    Slh(Shake(S128)).check::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    Slh(Shake(F128)).check::<32, 17_088>(10, "SLH-DSA-SHAKE-128f")?;
    Slh(Shake(S192)).check::<48, 16_224>(11, "SLH-DSA-SHAKE-192s")?;
    Slh(Shake(F192)).check::<48, 35_664>(12, "SLH-DSA-SHAKE-192f")?;
    Slh(Shake(S256)).check::<64, 29_792>(13, "SLH-DSA-SHAKE-256s")?;
    Slh(Shake(F256)).check::<64, 49_856>(14, "SLH-DSA-SHAKE-256f")
}

fn reject_changes<const K: usize, const S: usize>(
    pair: [Sample<K, S>; 2],
    scheme: Scheme,
    wrong: Scheme,
) -> Check<()> {
    let body = transfer();
    let mut amount = body;
    amount[98] ^= 1; // 1250 -> 1251
    let mut sequence = body;
    sequence[106] ^= 1; // 7 -> 6
    for Sample { key, mut signature } in pair {
        assert_eq!(scheme.verify(&key, &body, CONTEXT, &signature), Ok(true));
        assert_eq!(scheme.verify(&key, &amount, CONTEXT, &signature), Ok(false));
        assert_eq!(
            scheme.verify(&key, &sequence, CONTEXT, &signature),
            Ok(false)
        );
        assert_eq!(
            scheme.verify(&key, &body, b"QGX/TX/v2", &signature),
            Ok(false)
        );
        assert_eq!(wrong.verify(&key, &body, CONTEXT, &signature), Ok(false));
        *signature.first_mut().ok_or("empty transfer signature")? ^= 1;
        assert_eq!(scheme.verify(&key, &body, CONTEXT, &signature), Ok(false));
    }
    Ok(())
}

#[test]
fn transaction_binding() -> Check<()> {
    reject_changes(samples::<1952, 3309>(1, "ML-DSA-65")?, Ml(Dsa65), Ml(Dsa44))?;
    // SHA2 and SHAKE have identical field sizes for a given SLH-DSA shape.
    reject_changes(
        samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?,
        Slh(Shake(S128)),
        Slh(Sha2(S128)),
    )
}
