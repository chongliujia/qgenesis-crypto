//! Local policy tests use public digest labels. Real NIST encodings are
//! exercised separately in mlkem_delivery.rs.

use super::{Error, KeyInput, MlKem, Record, Route, Slot, preflight};
use crate::tests::decode_hex;

const FILE: Route<'static> = Route {
    id: b"receiver-B",
    purpose: b"offline-file",
    set: MlKem::Kem768,
};

fn entry(revision: u64, label: u8) -> Record {
    Record {
        revision,
        hash: [label; 32],
        valid: 100..200,
        fresh_until: 120,
    }
}

// With metadata in good standing, malformed inputs must reach the old
// preflight error. A policy refusal must stop *before* that step.
fn probe(slot: &mut Slot<'_>, now: u64, route: Route<'_>) -> Option<Error> {
    slot.preflight(now, route, KeyInput::Raw(&[]), 1088, 32)
        .err()
}

const MALFORMED: Option<Error> = Some(Error::Input(preflight::Error::PublicKey));

#[test]
fn record_and_route_boundaries() -> Result<(), Error> {
    for bytes in [&[][..], &[1; 256]] {
        for route in [
            Route { id: bytes, ..FILE },
            Route {
                purpose: bytes,
                ..FILE
            },
        ] {
            assert_eq!(Slot::new(route, entry(0, 1)).err(), Some(Error::Route));
        }
    }
    for route in [
        Route {
            id: b"a",
            purpose: &[0; 255],
            ..FILE
        },
        Route {
            id: &[0; 255],
            purpose: b"b",
            ..FILE
        },
    ] {
        let mut slot = Slot::new(route, entry(1, 1))?;
        assert_eq!(probe(&mut slot, 100, route), MALFORMED);
    }
    assert_eq!(Slot::new(FILE, entry(0, 0)).err(), Some(Error::Revision));
    for (start, end, fresh) in [(5, 5, 5), (6, 5, 5), (5, 10, 4), (5, 10, 5), (5, 10, 11)] {
        let record = Record {
            valid: start..end,
            fresh_until: fresh,
            ..entry(1, 1)
        };
        assert_eq!(Slot::new(FILE, record).err(), Some(Error::Window));
    }
    let mut slot = Slot::new(FILE, entry(7, 1))?;
    for route in [
        Route {
            id: b"receiver-A",
            ..FILE
        },
        Route {
            purpose: b"offline-file\0",
            ..FILE
        },
        Route {
            set: MlKem::Kem1024,
            ..FILE
        },
    ] {
        assert_eq!(probe(&mut slot, 100, route), Some(Error::Route));
        assert_eq!(slot.update(100, route, 7, entry(8, 2)), Err(Error::Route));
        assert_eq!(slot.revoke(route, 7), Err(Error::Route));
    }
    assert_eq!(probe(&mut slot, 100, FILE), MALFORMED);
    Ok(())
}

#[test]
fn validity_and_freshness() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(7, 1))?;
    for (now, expected) in [
        (99, Some(Error::NotYetValid)),
        (100, MALFORMED),
        (119, MALFORMED),
        (120, Some(Error::Stale)),
        (119, Some(Error::ClockRollback)),
        (199, Some(Error::Stale)),
        (200, Some(Error::Expired)),
        (199, Some(Error::ClockRollback)),
        (200, Some(Error::Expired)),
    ] {
        assert_eq!(probe(&mut slot, now, FILE), expected);
    }
    let record = Record {
        valid: 0..1,
        fresh_until: 1,
        ..entry(1, 0)
    };
    let mut short = Slot::new(FILE, record)?;
    assert_eq!(probe(&mut short, 0, FILE), MALFORMED);
    assert_eq!(probe(&mut short, 1, FILE), Some(Error::Expired));
    Ok(())
}

#[test]
fn refresh_keeps_key_window() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(7, 1))?;
    for (end, fresh) in [(200, 119), (200, 120), (201, 180)] {
        let next = Record {
            valid: 100..end,
            fresh_until: fresh,
            ..entry(8, 1)
        };
        assert_eq!(slot.update(110, FILE, 7, next), Err(Error::Refresh));
    }
    assert_eq!(probe(&mut slot, 120, FILE), Some(Error::Stale));
    let next = Record {
        fresh_until: 180,
        ..entry(8, 1)
    };
    slot.update(121, FILE, 7, next)?;
    assert_eq!(slot.revoke(FILE, 7), Err(Error::Revision));
    assert_eq!(probe(&mut slot, 179, FILE), MALFORMED);
    assert_eq!(probe(&mut slot, 180, FILE), Some(Error::Stale));
    assert!(slot.retired.iter().all(Option::is_none));
    let expired = Record {
        fresh_until: 200,
        ..entry(9, 1)
    };
    assert_eq!(slot.update(200, FILE, 8, expired), Err(Error::Expired));
    Ok(())
}

#[test]
fn failed_update_preserves_binding() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(7, 1))?;
    for (expected, revision) in [(6, 8), (7, 6), (7, 7)] {
        assert_eq!(
            slot.update(100, FILE, expected, entry(revision, 2)),
            Err(Error::Revision)
        );
    }
    for (start, end, fresh, error) in [
        (100, 200, 100, Error::Window),
        (110, 200, 120, Error::NotYetValid),
        (100, 105, 105, Error::Expired),
        (100, 200, 105, Error::Stale),
    ] {
        let next = Record {
            valid: start..end,
            fresh_until: fresh,
            ..entry(8, 2)
        };
        assert_eq!(slot.update(105, FILE, 7, next), Err(error));
        assert_eq!(
            slot.update(104, FILE, 7, entry(8, 2)),
            Err(Error::ClockRollback)
        );
        assert_eq!(slot.current.revision, 7);
        assert_eq!(slot.current.hash, [1; 32]);
        assert_eq!(slot.current.valid, 100..200);
        assert_eq!(slot.current.fresh_until, 120);
        assert!(slot.retired.iter().all(Option::is_none));
    }
    assert_eq!(probe(&mut slot, 104, FILE), Some(Error::ClockRollback));
    assert_eq!(probe(&mut slot, 105, FILE), MALFORMED);
    slot.update(105, FILE, 7, entry(10, 2))?;
    Ok(())
}

#[test]
fn revoked_and_retired_pins() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(7, 1))?;
    slot.revoke(FILE, 7)?;
    slot.revoke(FILE, 7)?;
    let refresh = Record {
        fresh_until: 180,
        ..entry(8, 1)
    };
    assert_eq!(slot.update(110, FILE, 7, refresh), Err(Error::Revoked));
    assert_eq!(probe(&mut slot, 110, FILE), Some(Error::Revoked));
    slot.update(110, FILE, 7, entry(8, 2))?;
    assert_eq!(slot.revoke(FILE, 7), Err(Error::Revision));
    assert_eq!(probe(&mut slot, 110, FILE), MALFORMED);
    slot.update(111, FILE, 8, entry(9, 3))?;
    for label in [1, 2] {
        assert_eq!(
            slot.update(112, FILE, 9, entry(10, label)),
            Err(Error::Retired)
        );
    }
    assert_eq!(slot.current.hash, [3; 32]);
    slot.revoke(FILE, 9)?;
    assert_eq!(probe(&mut slot, 200, FILE), Some(Error::Revoked));
    Ok(())
}

#[test]
fn history_never_evicts() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(1, 0))?;
    for label in 1_u8..=8 {
        let expected = u64::from(label);
        slot.update(100, FILE, expected, entry(expected + 1, label))?;
    }
    assert_eq!(
        slot.update(100, FILE, 9, entry(10, 9)),
        Err(Error::HistoryFull)
    );
    for old in 0..8 {
        assert_eq!(
            slot.update(100, FILE, 9, entry(10, old)),
            Err(Error::Retired)
        );
    }
    let refresh = Record {
        fresh_until: 150,
        ..entry(10, 8)
    };
    slot.update(100, FILE, 9, refresh)?;
    slot.revoke(FILE, 10)?;
    assert_eq!(
        slot.update(100, FILE, 10, entry(11, 9)),
        Err(Error::HistoryFull)
    );
    assert_eq!(probe(&mut slot, 100, FILE), Some(Error::Revoked));
    Ok(())
}

#[test]
fn revision_and_clock_limits() -> Result<(), Error> {
    let mut slot = Slot::new(FILE, entry(1, 1))?;
    let last = || Record {
        valid: 0..u64::MAX,
        fresh_until: u64::MAX,
        ..entry(u64::MAX, 2)
    };
    slot.update(u64::MAX - 1, FILE, 1, last())?;
    assert_eq!(probe(&mut slot, u64::MAX - 1, FILE), MALFORMED);
    assert_eq!(
        slot.update(u64::MAX - 1, FILE, u64::MAX, last()),
        Err(Error::Revision)
    );
    assert_eq!(probe(&mut slot, u64::MAX, FILE), Some(Error::Expired));
    slot.revoke(FILE, u64::MAX)?;
    assert_eq!(probe(&mut slot, u64::MAX, FILE), Some(Error::Revoked));
    Ok(())
}

#[test]
fn checked_input_is_bound() -> Result<(), &'static str> {
    // Published ek and H(ek) from the OpenSSL exchange fixture.
    let mut fields = include_str!("../vectors/mlkem-exchange.txt")
        .lines()
        .nth(1)
        .ok_or("missing 768")?
        .split(' ');
    assert_eq!(fields.next(), Some("768"));
    let key = decode_hex::<1184>(fields.next().ok_or("ek")?)?;
    let hash = decode_hex::<32>(fields.next().ok_or("digest")?)?;
    let mut slot = Slot::new(
        FILE,
        Record {
            hash,
            ..entry(7, 1)
        },
    )
    .map_err(|_| "record")?;
    for (c, s) in [(1087, 32), (1088, 33)] {
        assert_eq!(
            slot.preflight(100, FILE, KeyInput::Raw(&key), c, s).err(),
            Some(Error::Input(preflight::Error::OutputLength))
        );
    }
    assert_eq!(
        slot.preflight(100, FILE, KeyInput::Spki(&key), 1088, 32)
            .err(),
        MALFORMED
    );
    let checked = slot
        .preflight(100, FILE, KeyInput::Raw(&key), 1088, 32)
        .map_err(|_| "preflight")?;
    assert_eq!(checked.key().hash(), &hash);
    let mut calls = 0;
    assert_eq!(
        checked.plan().check(191, |_, width| {
            calls += 1;
            Some(width)
        }),
        Err(crate::requests::Error::Strength)
    );
    assert_eq!(calls, 0);
    // The same key and digest cannot override either time boundary. A trusted
    // refresh can restore freshness, but cannot extend the original end.
    let use_key = |slot: &mut Slot<'_>, now| {
        slot.preflight(now, FILE, KeyInput::Raw(&key), 1088, 32)
            .map(|checked| *checked.key().hash())
    };
    assert_eq!(use_key(&mut slot, 119), Ok(hash));
    assert_eq!(use_key(&mut slot, 120), Err(Error::Stale));
    assert_eq!(use_key(&mut slot, 119), Err(Error::ClockRollback));
    let refresh = Record {
        hash,
        fresh_until: 180,
        ..entry(8, 1)
    };
    assert_eq!(slot.update(121, FILE, 7, refresh), Ok(()));
    assert_eq!(use_key(&mut slot, 121), Ok(hash));
    assert_eq!(use_key(&mut slot, 180), Err(Error::Stale));
    assert_eq!(use_key(&mut slot, 200), Err(Error::Expired));
    Ok(())
}
