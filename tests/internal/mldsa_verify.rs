//! Verification boundaries and an independent, public OpenSSL transaction.

use super::{DRAW_LIMIT, MlDsa, Poly8380417, Q, SampleError, VerifyError};
use crate::tests::decode_hex;

type Check = Result<(), &'static str>;
const SETS: [(MlDsa, usize, i64, usize); 3] = [
    (MlDsa::Dsa44, 39, 95_232, 6),
    (MlDsa::Dsa65, 49, 261_888, 4),
    (MlDsa::Dsa87, 60, 261_888, 4),
];

#[test]
fn challenge_draw_boundaries() -> Check {
    assert_eq!(DRAW_LIMIT, 221);
    assert_eq!(
        VerifyError::from(SampleError::Limit),
        VerifyError::SamplingLimit
    );
    assert_eq!(
        VerifyError::from(SampleError::Index),
        VerifyError::Invariant
    );
    for (set, tau, _, _) in SETS {
        let mut draws = [255; 221];
        assert!(matches!(
            set.sample_in_ball(&draws),
            Err(VerifyError::SamplingLimit)
        ));
        // After rejecting the prefix, selecting position zero repeatedly
        // moves each previous sign into the next consecutive high position.
        let signs = (1_u64 << (tau - 1)) | 0x0181;
        draws
            .get_mut(..8)
            .ok_or("missing signs")?
            .copy_from_slice(&signs.to_le_bytes());
        draws.get_mut(221 - tau..).ok_or("missing choices")?.fill(0);
        let c = set
            .sample_in_ball(&draws)
            .map_err(|_| "last draw should succeed")?;
        for (i, &r) in c.coefficients().iter().enumerate() {
            let expected = match i {
                0 => Q - 1,
                n if n <= 256 - tau => 0,
                n => match n - (257 - tau) {
                    0 | 7 | 8 => Q - 1,
                    _ => 1,
                },
            };
            assert_eq!(r, expected, "position {i}");
        }
        *draws.get_mut(221 - tau).ok_or("missing first choice")? = 255;
        assert!(matches!(
            set.sample_in_ball(&draws),
            Err(VerifyError::SamplingLimit)
        ));
        // j == i is legal, including 255 on the last iteration.
        draws.fill(0);
        for (byte, choice) in draws.iter_mut().skip(8).zip((0..=255_u8).skip(256 - tau)) {
            *byte = choice;
        }
        let c = set
            .sample_in_ball(&draws)
            .map_err(|_| "equal position rejected")?;
        for (i, &r) in c.coefficients().iter().enumerate() {
            assert_eq!(r, i64::from(i >= 256 - tau));
        }
    }
    Ok(())
}

#[test]
fn high_bits_and_hints() {
    for (set, _, gamma, _) in SETS {
        let m = (Q - 1) / (2 * gamma);
        for h in 0..m {
            let center = h * 2 * gamma;
            for delta in [-gamma + 1, -1, 0, 1, gamma] {
                let r = (center + delta).rem_euclid(Q);
                assert_eq!(set.use_hint(r, false), h);
                let adjustment = if delta > 0 { 1 } else { -1 };
                assert_eq!(set.use_hint(r, true), (h + adjustment).rem_euclid(m));
            }
        }
        // The wrapped interval contains one extra residue.
        assert_eq!(set.use_hint(Q - 1 - gamma, false), m - 1);
        assert_eq!(set.use_hint(Q - 1 - gamma, true), 0);
        assert_eq!(set.use_hint(Q - gamma, false), 0);
        assert_eq!(set.use_hint(Q - gamma, true), m - 1);
        assert_eq!(set.use_hint(Q - 1, true), m - 1);
    }
}

#[test]
fn row_encoding() -> Check {
    for (set, _, gamma, width) in SETS {
        let m = (Q - 1) / (2 * gamma);
        let hints = [0_u8, 3, 4, 127, 128, 254, 255];
        let mut coefficients = [0; 256];
        let mut expected = [0; 192];
        for (i, value) in (0..=255_u8).zip(&mut coefficients) {
            let base = (i64::from(i) * 13 + 5) % m;
            *value = base * (2 * gamma) + 1;
            let high = (base + i64::from(hints.contains(&i))) % m;
            for bit in 0..width {
                if high & (1 << bit) != 0 {
                    let position = usize::from(i) * width + bit;
                    *expected.get_mut(position / 8).ok_or("packing overflow")? |=
                        1 << (position % 8);
                }
            }
        }
        let mut buffer = [0xff; 192];
        let row = set
            .encode_high(&Poly8380417(coefficients), &hints, &mut buffer)
            .map_err(|_| "row not encoded")?;
        assert_eq!(Some(row), expected.get(..32 * width));
        assert!(buffer.iter().skip(32 * width).all(|&byte| byte == 0xff));
    }
    Ok(())
}

#[test]
fn transfer_binding() -> Check {
    let mut lines = include_str!("../vectors/mldsa-transfer.txt").lines();
    let mut pk = decode_hex::<1952>(lines.next().ok_or("missing pk")?)?;
    let mut msg = decode_hex::<114>(lines.next().ok_or("missing transfer")?)?;
    let mut sig = decode_hex::<3309>(lines.next().ok_or("missing signature")?)?;
    assert!(lines.next().is_none());
    let set = MlDsa::Dsa65;
    let ctx = b"QGX/TX/v1";
    let mut body = [0; 114];
    body[0] = 1;
    body.get_mut(2..34).ok_or("chain")?.fill(0x11);
    body.get_mut(34..66).ok_or("sender")?.fill(0x22);
    body.get_mut(66..98).ok_or("recipient")?.fill(0x33);
    body.get_mut(98..106)
        .ok_or("amount")?
        .copy_from_slice(&1250_u64.to_le_bytes());
    body.get_mut(106..)
        .ok_or("nonce")?
        .copy_from_slice(&7_u64.to_le_bytes());
    assert_eq!(msg, body);
    assert_eq!(set.verify(&pk, &msg, ctx, &sig), Ok(true));

    for other in [&b""[..], b"QGX/TX/v2", &[0; 256]] {
        assert_eq!(set.verify(&pk, &msg, other, &sig), Ok(false));
    }
    assert_eq!(set.verify(&pk, &[], ctx, &sig), Ok(false));
    msg[98] = 0xe3;
    assert_eq!(set.verify(&pk, &msg, ctx, &sig), Ok(false));
    pk[0] ^= 1;
    assert_eq!(set.verify(&pk, &body, ctx, &sig), Ok(false));
    pk[0] ^= 1;
    sig[0] ^= 1;
    assert_eq!(set.verify(&pk, &body, ctx, &sig), Ok(false));
    Ok(())
}

#[test]
fn invalid_encodings() -> Check {
    let mut lines = include_str!("../vectors/mldsa-transfer.txt").lines();
    let pk = decode_hex::<1952>(lines.next().ok_or("missing pk")?)?;
    let msg = decode_hex::<114>(lines.next().ok_or("missing transfer")?)?;
    let mut sig = decode_hex::<3309>(lines.next().ok_or("missing signature")?)?;
    let verify = |key: &[u8], bytes: &[u8]| MlDsa::Dsa65.verify(key, &msg, b"QGX/TX/v1", bytes);
    let mut long_pk = [0; 1953];
    let mut long_sig = [0; 3310];
    long_pk.get_mut(..1952).ok_or("key")?.copy_from_slice(&pk);
    long_sig
        .get_mut(..3309)
        .ok_or("signature")?
        .copy_from_slice(&sig);
    assert_eq!(verify(&long_pk, &sig), Ok(false));
    assert_eq!(verify(&pk, &long_sig), Ok(false));
    assert_eq!(verify(pk.get(..1951).ok_or("key")?, &sig), Ok(false));
    assert_eq!(verify(&[0; 1953], &sig), Ok(false));
    assert_eq!(verify(&pk, sig.get(..3308).ok_or("signature")?), Ok(false));
    assert_eq!(verify(&pk, &[0; 3310]), Ok(false));
    assert_eq!(verify(&pk, &[0; 3309]), Ok(false));
    sig[3308] = 56; // End of last hint row exceeds omega.
    assert_eq!(verify(&pk, &sig), Ok(false));
    Ok(())
}

// Reference values from direct evaluation and schoolbook convolution.
// See tests/vectors/README.md for the independent calculation.
#[test]
fn chapter_tc44_first_row() -> Check {
    let mut fields = include_str!("../vectors/mldsa-format.txt")
        .lines()
        .find_map(|line| line.strip_prefix("65 3 44 "))
        .ok_or("missing tc44")?
        .split(' ');
    let pk = decode_hex::<1952>(fields.nth(1).ok_or("missing public key")?)?;
    let sig = decode_hex::<3309>(fields.next().ok_or("missing signature")?)?;
    let set = MlDsa::Dsa65;
    let key = set.decode_public_key(&pk).ok_or("key")?;
    let parts = set.decode_signature(&sig).ok_or("signature")?;
    let challenge = set
        .challenge_ntt(parts.challenge())
        .map_err(|_| "challenge")?;
    let w = set
        .reconstruct(&key, &parts, &challenge, 0)
        .map_err(|_| "row")?;
    assert_eq!(
        &w.coefficients()[..12],
        &[
            1_165_627, 3_684_750, 2_074_402, 3_672_151, 2_197_028, 7_059_295, 2_313_474, 6_216_531,
            1_198_933, 6_114_282, 3_869_467, 4_980_887,
        ]
    );
    let hints = parts.hint(0).ok_or("first hints")?;
    assert_eq!(hints, [5, 11, 21, 48, 52, 86, 97, 142, 187]);
    let mut buffer = [0; 192];
    for (positions, expected) in [
        (&[][..], [0x72, 0x74, 0xd4, 0xc4, 0xc2, 0xa7]),
        (hints, [0x72, 0x74, 0xe4, 0xc4, 0xc2, 0x97]),
    ] {
        let encoded = set
            .encode_high(&w, positions, &mut buffer)
            .map_err(|_| "encoding")?;
        assert_eq!(encoded.get(..6), Some(expected.as_slice()));
    }
    Ok(())
}
