//! V90. Compare actual checkpoint bytes against a hand-assembled record.

use super::{Error, Registration, State, Verifier};
use crate::{
    poly::MlDsa::Dsa65,
    sha3::sha3_256,
    slh::{Shape::S128, SlhDsa},
    tests::{
        decode_hex,
        transfer_signatures::{CONTEXT, samples, transfer},
    },
    verification::{
        Action, Error as Policy, Scheme,
        pin::{
            Pin,
            tests::{ML_PINS, SLH_PINS},
        },
        registry::Replacement,
    },
};

type Check<T = ()> = Result<T, &'static str>;
const ML: Scheme = Scheme::Ml(Dsa65);
const SLH: Scheme = Scheme::Slh(SlhDsa::Shake(S128));
const RECORD: &str = concat!(
    "5147563106090000000000000009000000000000000500000000000000140000000000000028",
    "88d7d20227529c88b9658a34e879254a02736a37819b75decffa098f44ac2cdd",
    "6e6f64652d415147582f54582f763102000000000000002901",
    "962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777"
);
const SEAL: &str = "8a5bdab21425edcbb705c58b706f18e6d8110373728827a58dc57968251c05d1";

fn encode<const N: usize>(scheme: Scheme, raw: &[u8]) -> [u8; N] {
    let mut der = [0; N];
    assert_eq!(scheme.encode_spki(raw, &mut der), Some(()));
    der
}

fn ml(der: &[u8]) -> Check<Registration<'_>> {
    Ok(Registration {
        identity: b"node-A",
        purpose: CONTEXT,
        scheme: ML,
        revision: 9,
        pin: Pin {
            generation: 5,
            valid: 20..40,
            digest: decode_hex(ML_PINS[1])?,
        },
        der,
    })
}

#[test]
fn frozen_snapshot() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let first = encode::<1974>(ML, &a.key);
    let next = encode::<1974>(ML, &b.key);
    let mut registration = ml(&first)?;
    registration.revision = 2;
    registration.pin = Pin {
        generation: 4,
        valid: 10..30,
        digest: decode_hex(ML_PINS[0])?,
    };
    let mut live = Verifier::new(registration).map_err(|_| "initial key")?;
    let incoming = Replacement {
        pin: ml(&next)?.pin,
        der: &next,
    };
    assert_eq!(live.rotate(20, 2, 7, 4, incoming), Ok(()));
    assert_eq!(live.change(30, 7, 9, 5, Action::Revoke), Ok(()));
    let old = live.checkpoint();
    let body = transfer();
    assert_eq!(
        live.verify(41, CONTEXT, &body, &b.signature).err(),
        Some(Policy::Revoked)
    );

    let expected = decode_hex::<127>(RECORD)?;
    let seal = decode_hex(SEAL)?;
    assert_eq!(live.checkpoint().as_bytes(), expected);
    assert_eq!(live.checkpoint().seal(), seal);
    // A failed request advanced only the clock, yet the earlier seal is stale.
    assert_eq!(
        Verifier::restore(ml(&next)?, old.as_bytes(), &seal).err(),
        Some(Error::Seal)
    );
    let mut restored =
        Verifier::restore(ml(&next)?, &expected, &seal).map_err(|_| "frozen restore")?;
    assert!(matches!(restored.status(), (9, 5, State::Revoked, 41)));
    assert_eq!(restored.checkpoint().as_bytes(), expected);
    assert_eq!(
        restored.verify(40, CONTEXT, &body, &b.signature).err(),
        Some(Policy::ClockRollback)
    );
    assert_eq!(
        restored.verify(41, CONTEXT, &body, &b.signature).err(),
        Some(Policy::Revoked)
    );
    assert_eq!(
        restored.change(41, 9, 10, 5, Action::Resume),
        Err(Policy::Revoked)
    );
    let old_pin = Pin {
        generation: 6,
        valid: 41..99,
        digest: decode_hex(ML_PINS[0])?,
    };
    assert_eq!(
        restored.rotate(
            41,
            9,
            10,
            5,
            Replacement {
                pin: old_pin,
                der: &first
            }
        ),
        Err(Policy::Retired)
    );
    assert_eq!(restored.checkpoint().as_bytes(), expected);
    Ok(())
}

#[test]
fn configuration_and_seal() -> Check {
    let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = encode::<1974>(ML, &b.key);
    let other = encode::<1974>(ML, &a.key);
    let expected = decode_hex::<127>(RECORD)?;
    let seal = decode_hex(SEAL)?;
    let reject = |config| Verifier::restore(config, &expected, &seal).err();
    let mut wrong_scheme = ml(&der)?;
    wrong_scheme.scheme = SLH;
    for config in [wrong_scheme, ml(&other)?] {
        assert_eq!(
            reject(config),
            Some(Error::Configuration(Policy::PublicKey))
        );
    }
    let mut alternate = ml(&other)?;
    alternate.pin.digest = decode_hex(ML_PINS[0])?;
    assert_eq!(reject(alternate), Some(Error::Binding));
    for field in 0..6 {
        let mut config = ml(&der)?;
        match field {
            0 => config.identity = b"node-B",
            1 => config.purpose = b"QGX/TX/v2",
            2 => config.revision += 1,
            3 => config.pin.generation += 1,
            4 => config.pin.valid.start -= 1,
            _ => config.pin.valid.end += 1,
        }
        assert_eq!(reject(config), Some(Error::Binding));
    }
    // Identical concatenation, different label boundaries.
    let mut config = ml(&der)?;
    config.identity = b"node-AQ";
    config.purpose = b"GX/TX/v1";
    assert_eq!(reject(config), Some(Error::Binding));
    for i in 0..expected.len() {
        let mut changed = expected;
        *changed.get_mut(i).ok_or("record index")? ^= 0x80;
        assert_eq!(
            Verifier::restore(ml(&der)?, &changed, &seal).err(),
            Some(Error::Seal)
        );
        if i < 85 {
            assert_eq!(
                Verifier::restore(ml(&der)?, &changed, &sha3_256(&changed)).err(),
                Some(Error::Binding)
            );
        }
        let why = if i < 82 { Error::Length } else { Error::Seal };
        assert_eq!(
            Verifier::restore(ml(&der)?, expected.split_at(i).0, &seal).err(),
            Some(why)
        );
    }
    assert_eq!(
        Verifier::restore(ml(&der)?, &[0; 847], &seal).err(),
        Some(Error::Length)
    );
    Ok(())
}

// Give malformed records a matching digest to exercise structural validation.
fn malformed(config: Registration<'_>, bytes: &[u8], error: Error) {
    assert_eq!(
        Verifier::restore(config, bytes, &sha3_256(bytes)).err(),
        Some(error)
    );
}

#[test]
fn invalid_lifecycle() -> Check {
    let [_, b] = samples::<1952, 3309>(1, "ML-DSA-65")?;
    let der = encode::<1974>(ML, &b.key);
    let record = decode_hex::<127>(RECORD)?;
    for (offset, byte, reason) in [
        (85, 3, Error::State),
        (85, 255, Error::State),
        (93, 19, Error::History),
        (94, 9, Error::History),
        (94, 255, Error::History),
        (94, 0, Error::Length),
        (94, 2, Error::Length),
    ] {
        let mut bytes = record;
        *bytes.get_mut(offset).ok_or("lifecycle field")? = byte;
        malformed(ml(&der)?, &bytes, reason);
    }
    for n in 85..record.len() {
        malformed(ml(&der)?, record.split_at(n).0, Error::Length);
    }
    let mut short_revision = record;
    short_revision[13] = 2;
    let mut config = ml(&der)?;
    config.revision = 2;
    malformed(config, &short_revision, Error::History);
    let mut short_generation = record;
    short_generation[21] = 1;
    let mut config = ml(&der)?;
    config.pin.generation = 1;
    malformed(config, &short_generation, Error::History);
    let mut current = record;
    current[95..].copy_from_slice(&sha3_256(&b.key));
    malformed(ml(&der)?, &current, Error::History);
    let mut repeated = [0; 159];
    repeated[..127].copy_from_slice(&record);
    repeated[94] = 2;
    repeated[127..].copy_from_slice(&record[95..]);
    malformed(ml(&der)?, &repeated, Error::History);
    repeated[94] = 1;
    malformed(ml(&der)?, &repeated, Error::Length);
    // One rotation and no other change is possible at revision 2.
    short_revision[85] = 0;
    let mut config = ml(&der)?;
    config.revision = 2;
    let mut expired = Verifier::restore(config, &short_revision, &sha3_256(&short_revision))
        .map_err(|_| "expired")?;
    assert_eq!(
        expired.verify(41, CONTEXT, &transfer(), &b.signature).err(),
        Some(Policy::Expired)
    );
    Ok(())
}

#[test]
fn history_and_limits() -> Check {
    let [a, b] = samples::<32, 7856>(9, "SLH-DSA-SHAKE-128s")?;
    let der = encode::<50>(SLH, &a.key);
    let other = encode::<50>(SLH, &b.key);
    let digest = decode_hex(SLH_PINS[0])?;
    let config = |len| Registration {
        identity: [0; 255].split_at(len).0,
        purpose: [0xff; 255].split_at(len).0,
        scheme: SLH,
        revision: 10,
        pin: Pin {
            generation: 9,
            valid: 20..40,
            digest,
        },
        der: &der,
    };
    let start = Verifier::new(config(1))
        .map_err(|_| "shortest")?
        .checkpoint();
    assert_eq!(start.as_bytes().len(), 82);
    let mut early =
        Verifier::restore(config(1), start.as_bytes(), &start.seal()).map_err(|_| "future key")?;
    assert_eq!(
        early.verify(19, &[0xff], &[], &[]).err(),
        Some(Policy::NotYetValid)
    );

    // Hand-assemble the largest record with eight distinct synthetic history entries.
    let mut bytes = [0; 846];
    bytes[..6].copy_from_slice(b"QGV1\xff\xff");
    bytes[13] = 10;
    bytes[21] = 9;
    bytes[29] = 20;
    bytes[37] = 40;
    bytes[38..70].copy_from_slice(&digest);
    bytes[325..580].fill(255);
    bytes[580] = 1;
    bytes[588] = 20;
    bytes[589] = 8;
    for (id, hash) in (1_u8..=8).zip(bytes[590..].as_chunks_mut::<32>().0) {
        hash.fill(id);
    }
    let seal = decode_hex("beffed5efbd0d90e31dfed1bfdfd63fd24647ab6709013f485cd5ea49371211c")?;
    let mut restored = Verifier::restore(config(255), &bytes, &seal).map_err(|_| "longest")?;
    assert!(matches!(restored.status(), (10, 9, State::Suspended, 20)));
    assert_eq!(restored.checkpoint().as_bytes(), bytes);
    assert_eq!(
        restored.verify(20, &[255; 255], &[], &[]).err(),
        Some(Policy::Suspended)
    );
    let pin = Pin {
        generation: 10,
        valid: 20..40,
        digest: decode_hex(SLH_PINS[1])?,
    };
    assert_eq!(
        restored.rotate(20, 10, 11, 9, Replacement { pin, der: &other }),
        Err(Policy::HistoryFull)
    );
    assert_eq!(restored.checkpoint().as_bytes(), bytes);
    assert_eq!(restored.change(20, 10, 11, 9, Action::Resume), Ok(()));
    assert!(matches!(restored.status(), (11, 9, State::Enabled, 20)));
    Ok(())
}
