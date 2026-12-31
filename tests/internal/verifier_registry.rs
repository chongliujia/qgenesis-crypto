//! V89. Compare the public registry with a small independent transition table.

use super::*;
use crate::{
    poly::MlDsa::Dsa65,
    slh::{Shape::S128, SlhDsa},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::pin::tests::ML_PINS,
};
use Action::{Resume, Revoke, Suspend};

type Check = Result<(), &'static str>;
const ML: Scheme = Scheme::Ml(Dsa65);

// OpenSSL 3.5.9, V89.4. Synthetic SPKI encodings, no signing material.
const PINS: [&str; 10] = [
    "72b1eb81900fef4e6f644b38ad8edcce79b8a8fa42c91e0f1b9966a23df26e31",
    "42385606bcbdec442642a3250ca9ceaeb7bb703df886e1b24019f6f6766b4d66",
    "05bd26f31ff54f12454f6380bc65ba5785d69f4f58b01557fbee4512176ec2e3",
    "42acae611c369d11dde7811c509b049d345b103f0b06a6e649eff5cff5381ab7",
    "5986aead27486b6feac18b9f82a8cca3b76cdbe8296409903fdf4c10d6378869",
    "0d2fd46e2db07424e8851804291abe19c0f284a5e08def2bc03d1d600101dc8b",
    "cde4c0f5064300ba8aa5ef0eb95674f7667c09b9bee04c6a25c8e7573aa024fd",
    "f2a1876f0e2188ff1ba75138f8483dfe32ae9418e1eb187c2f5b207ef95ce539",
    "0c2f3eedef9bdadf0956e4e5ae483a47c3471ddafb052507e8d39abf099b1ed0",
    "3a649c239e06904346a5bef69324c4f1d0606c33d5cf9a4a92a79272ce013137",
];

fn synthetic(n: u8) -> [u8; 50] {
    let mut der = [n; 50];
    der[..18].copy_from_slice(&[
        0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a,
        0x03, 0x21, 0,
    ]);
    der
}

fn pin(generation: u64, hex: &str) -> Result<Pin, &'static str> {
    Ok(Pin {
        generation,
        valid: 10..100,
        digest: decode_hex(hex)?,
    })
}

fn initial(der: &[u8]) -> Result<Registration<'_>, &'static str> {
    Ok(Registration {
        identity: b"payer\x00east",
        purpose: CONTEXT,
        scheme: Scheme::Slh(SlhDsa::Shake(S128)),
        revision: 1,
        pin: pin(1, PINS[0])?,
        der,
    })
}

#[test]
fn registration_limits() -> Check {
    let der = synthetic(0);
    for n in 0..=256 {
        let labels = [0xff; 256];
        let config = Registration {
            identity: labels.get(..n).ok_or("identity test size")?,
            ..initial(&der)?
        };
        let result = Verifier::new(config);
        if n == 0 || n == 256 {
            assert_eq!(result.err(), Some(Error::Identity));
        } else {
            let verifier = result.map_err(|_| "valid identity")?;
            assert!(matches!(verifier.status(), (1, 1, State::Enabled, 0)));
            assert!(size_of_val(&verifier) <= 512);
        }
    }
    let invalid = [0; 12];
    for (id, revision, input, expected) in [
        (&[][..], 0, &invalid[..], Error::Identity),
        (&[0][..], 0, &invalid, Error::Revision),
        (&[0][..], 1, &invalid, Error::PublicKey),
        (&[0][..], 1, &der, Error::Purpose),
    ] {
        let config = Registration {
            identity: id,
            purpose: &[],
            revision,
            ..initial(input)?
        };
        assert_eq!(Verifier::new(config).err(), Some(expected));
    }
    Ok(())
}

#[test]
fn ordered_management() -> Check {
    // Columns: suspend, resume, revoke. Rows: enabled, suspended, revoked.
    // Negative entries distinguish illegal transitions from permanent revocation.
    let table = [[1_i8, -1, 2], [-1, 0, 2], [-2, -2, 2]];
    let der = synthetic(0);
    for mut sequence in 0..3_usize.pow(5) {
        let mut verifier = Verifier::new(initial(&der)?).map_err(|_| "register")?;
        let mut state = 0;
        let mut revision = 1;
        for now in 10..15 {
            let column = sequence % 3;
            sequence /= 3;
            let action = match column {
                0 => Suspend,
                1 => Resume,
                _ => Revoke,
            };
            let next = revision + 3;
            let transition = table
                .get(state)
                .and_then(|row| row.get(column))
                .ok_or("model range")?;
            let expected = match *transition {
                -2 => Err(Error::Revoked),
                -1 => Err(Error::Transition),
                new => {
                    state = usize::try_from(new).map_err(|_| "invalid model")?;
                    Ok(())
                }
            };
            assert_eq!(verifier.change(now, revision, next, 1, action), expected);
            if expected.is_ok() {
                assert_eq!(
                    verifier.change(now, revision, next + 1, 1, Revoke),
                    Err(Error::Revision)
                );
                revision = next;
            }
            let (actual, generation, observed_state, time) = verifier.status();
            assert_eq!((actual, generation, time), (revision, 1, now));
            assert!(matches!(
                (state, observed_state),
                (0, State::Enabled) | (1, State::Suspended) | (2, State::Revoked)
            ));
        }
    }
    Ok(())
}

#[test]
fn counters_and_failure_order() -> Check {
    let der = synthetic(0);
    let mut v = Verifier::new(initial(&der)?).map_err(|_| "register")?;
    let top = u64::MAX;
    for (expected, next) in [(0, 2), (1, 1), (1, 0), (1 + (1 << 32), top)] {
        assert_eq!(
            v.change(20, expected, next, 0, Revoke),
            Err(Error::Revision)
        );
        assert_eq!(
            v.rotate(
                20,
                expected,
                next,
                0,
                Replacement {
                    pin: pin(2, PINS[1])?,
                    der: &[]
                }
            ),
            Err(Error::Revision)
        );
        assert!(matches!(v.status(), (1, 1, State::Enabled, 20)));
    }
    assert_eq!(v.change(19, 0, 1, 0, Suspend), Err(Error::ClockRollback));
    assert_eq!(v.change(21, 1, 2, 0, Suspend), Err(Error::Generation));
    assert_eq!(
        v.rotate(
            20,
            0,
            0,
            0,
            Replacement {
                pin: pin(0, PINS[0])?,
                der: &[]
            }
        ),
        Err(Error::ClockRollback)
    );
    assert_eq!(v.change(22, 1, top - 1, 1, Suspend), Ok(()));
    assert_eq!(v.change(23, top - 1, top, 1, Revoke), Ok(()));
    for next in [0, 1, top] {
        assert_eq!(v.change(top, top, next, 1, Resume), Err(Error::Revision));
    }
    assert!(matches!(
        v.status(),
        (u64::MAX, 1, State::Revoked, u64::MAX)
    ));
    Ok(())
}

#[test]
fn rotation_preserves_history() -> Check {
    let keys = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(synthetic);
    let mut verifier = Verifier::new(initial(&keys[0])?).map_err(|_| "register")?;
    for (i, (der, hex)) in keys.iter().zip(PINS).enumerate().skip(1).take(8) {
        let version = u64::try_from(i).map_err(|_| "index")?;
        assert_eq!(
            verifier.rotate(
                10,
                version,
                version + 1,
                version,
                Replacement {
                    pin: pin(version + 1, hex)?,
                    der
                }
            ),
            Ok(())
        );
    }
    let before = verifier.checkpoint();
    for (i, (der, hex)) in keys.iter().zip(PINS).enumerate() {
        let reason = match i {
            8 => Error::SameKey,
            9 => Error::HistoryFull,
            _ => Error::Retired,
        };
        assert_eq!(
            verifier.rotate(
                10,
                9,
                10,
                9,
                Replacement {
                    pin: pin(10, hex)?,
                    der
                }
            ),
            Err(reason)
        );
        assert_eq!(verifier.checkpoint().as_bytes(), before.as_bytes());
    }
    assert_eq!(verifier.change(11, 9, 10, 9, Revoke), Ok(()));
    assert!(matches!(verifier.status(), (10, 9, State::Revoked, 11)));
    Ok(())
}

#[test]
fn signatures_follow_current_registration() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let (mut old, mut new) = ([0; 1974], [0; 1974]);
    assert_eq!(ML.encode_spki(&a.key, &mut old), Some(()));
    assert_eq!(ML.encode_spki(&b.key, &mut new), Some(()));
    let mut v = Verifier::new(Registration {
        scheme: ML,
        revision: 11,
        pin: pin(4, ML_PINS[0])?,
        ..initial(&old)?
    })
    .map_err(|_| "register ML")?;
    let body = transfer();
    let verified = v
        .verify(10, CONTEXT, &body, &a.signature)
        .map_err(|_| "first key")?;
    assert!(core::ptr::eq(verified.message(), body.as_slice()));
    assert_eq!(v.change(10, 11, 12, 4, Suspend), Ok(()));
    assert_eq!(
        v.verify(11, CONTEXT, &body, &a.signature).err(),
        Some(Error::Suspended)
    );
    assert_eq!(
        v.rotate(
            12,
            12,
            13,
            4,
            Replacement {
                pin: pin(5, ML_PINS[0])?,
                der: &new
            }
        ),
        Err(Error::PublicKey)
    );
    assert!(matches!(v.status(), (12, 4, State::Suspended, 12)));
    assert_eq!(v.change(12, 12, 13, 4, Revoke), Ok(()));
    assert_eq!(
        v.verify(12, CONTEXT, &body, &a.signature).err(),
        Some(Error::Revoked)
    );
    assert_eq!(
        v.rotate(
            13,
            13,
            17,
            4,
            Replacement {
                pin: pin(5, ML_PINS[1])?,
                der: &new
            }
        ),
        Ok(())
    );
    check_replacement(&mut v, &a.signature, &b.signature);
    Ok(())
}

fn check_replacement(v: &mut Verifier<'_>, old: &[u8], new: &[u8]) {
    let body = transfer();
    assert!(matches!(v.status(), (17, 5, State::Enabled, 13)));
    assert_eq!(
        v.verify(13, CONTEXT, &body, old).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(
        v.verify(14, b"other", &body, new).err(),
        Some(Error::Purpose)
    );
    assert!(v.verify(14, CONTEXT, &body, new).is_ok());
    assert_eq!(
        v.verify(100, CONTEXT, &body, new).err(),
        Some(Error::Expired)
    );
    assert_eq!(
        v.verify(99, CONTEXT, &body, new).err(),
        Some(Error::ClockRollback)
    );
    assert!(matches!(v.status(), (17, 5, State::Enabled, 100)));
}
