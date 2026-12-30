//! R55. Hand-assembled bytes and independent OpenSSL 3.5.9 digests.

use super::super::{Error as SlotError, KeyInput, MlKem, Record, Route, Slot};
use super::Error;
use crate::{sha3::sha3_256, tests::decode_hex};

type Check = Result<(), &'static str>;
const FILE: Route<'static> = Route {
    id: b"Bob",
    purpose: b"file",
    set: MlKem::Kem768,
};
const HEX: &str = concat!(
    "51475331",
    "0000000000000079",
    "51474431",
    "0203040102",
    "0000000000000007",
    "0000000000000064",
    "000000000000012c",
    "00000000000000ff",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "426f62",
    "66696c65",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
);
const SEAL: &str = "5998ad25431dd6f65fe21702fefec7a46e333dd885481b8ad8f3ba88342e1ece";
const STATE: &str = "763d2a9c597bd655bc9c51bc2fedbea024ca9d044a8dd582117d8138845bd8a5";

fn record(revision: u64, byte: u8) -> Record {
    Record {
        revision,
        hash: [byte; 32],
        valid: 100..300,
        fresh_until: 255,
    }
}

#[test]
fn canonical_bytes_and_digests() -> Check {
    let bytes = decode_hex::<156>(HEX)?;
    let seal = decode_hex(SEAL)?;
    let state = decode_hex::<32>(STATE)?;
    let mut slot = Slot::new(FILE, record(5, 0xbb)).map_err(|_| "new")?;
    assert_eq!(slot.update(120, FILE, 5, record(6, 0xaa)), Ok(()));
    assert_eq!(slot.update(121, FILE, 6, record(7, 0xcc)), Ok(()));
    let old = slot.checkpoint();
    let prior = slot.state_id();
    assert_eq!(slot.revoke(FILE, 7), Ok(()));
    let snapshot = slot.checkpoint();
    assert_eq!(snapshot.as_bytes(), bytes);
    assert_eq!(snapshot.seal(), seal);
    assert_eq!(slot.state_id(), state);
    assert_ne!(prior, state);
    assert_eq!(
        Slot::restore(FILE, old.as_bytes(), &seal).err(),
        Some(Error::Seal)
    );
    let restored = Slot::restore(FILE, &bytes, &seal).map_err(|_| "restore")?;
    assert_eq!(restored.checkpoint().as_bytes(), bytes);
    assert_eq!(restored.state_id(), state);
    Ok(())
}

#[test]
fn bounds_and_full_history() -> Check {
    for (set, code) in [(MlKem::Kem512, 1), (MlKem::Kem768, 2), (MlKem::Kem1024, 3)] {
        let small = Route {
            id: &[0],
            purpose: &[255],
            set,
        };
        let slot = Slot::new(small, record(1, 0)).map_err(|_| "small")?;
        let snapshot = slot.checkpoint();
        assert_eq!(snapshot.as_bytes().len(), 87);
        assert_eq!(snapshot.as_bytes().get(16), Some(&code));
        let restored =
            Slot::restore(small, snapshot.as_bytes(), &snapshot.seal()).map_err(|_| "minimum")?;
        assert_eq!(restored.checkpoint().as_bytes(), snapshot.as_bytes());
    }
    let route = Route {
        id: &[0; 255],
        purpose: &[255; 255],
        ..FILE
    };
    let mut slot = Slot::new(route, record(1, 0)).map_err(|_| "large")?;
    for index in 1..=8_u8 {
        let rev = u64::from(index);
        assert_eq!(slot.update(100, route, rev, record(rev + 1, index)), Ok(()));
    }
    let snapshot = slot.checkpoint();
    assert_eq!(snapshot.as_bytes().len(), 851);
    let mut restored =
        Slot::restore(route, snapshot.as_bytes(), &snapshot.seal()).map_err(|_| "maximum")?;
    assert_eq!(restored.checkpoint().as_bytes(), snapshot.as_bytes());
    for old in 0..8 {
        assert_eq!(
            restored.update(100, route, 9, record(10, old)),
            Err(SlotError::Retired)
        );
    }
    assert_eq!(
        restored.update(100, route, 9, record(10, 9)),
        Err(SlotError::HistoryFull)
    );
    Ok(())
}

#[test]
fn rejected_snapshots() -> Check {
    let bytes = decode_hex::<156>(HEX)?;
    let seal = decode_hex(SEAL)?;
    for input in [&[][..], &[0; 86], &[0; 852]] {
        assert_eq!(Slot::restore(FILE, input, &seal).err(), Some(Error::Length));
    }
    for route in [
        Route { id: b"bob", ..FILE },
        Route {
            purpose: b"File",
            ..FILE
        },
        Route {
            id: b"Bo",
            purpose: b"bfile",
            ..FILE
        },
        Route {
            set: MlKem::Kem512,
            ..FILE
        },
    ] {
        assert_eq!(
            Slot::restore(route, &bytes, &seal).err(),
            Some(Error::Route)
        );
    }
    // Check the entire seal, then supply matching test digests to exercise
    // structural rejection independently of the trusted storage check.
    for i in 0..32 {
        let mut wrong = seal;
        *wrong.get_mut(i).ok_or("seal")? ^= 1;
        assert_eq!(Slot::restore(FILE, &bytes, &wrong).err(), Some(Error::Seal));
    }
    let reject = |input: &[u8]| Slot::restore(FILE, input, &sha3_256(input)).err();
    for length in 0..bytes.len() {
        assert!(reject(bytes.get(..length).ok_or("short")?).is_some());
    }
    let mut long = [0; 157];
    long[..156].copy_from_slice(&bytes);
    assert_eq!(reject(&long), Some(Error::Length));
    // Nine distinct entries fit the byte budget for short labels and a
    // tenth revision. The history limit must still reject the ninth.
    let mut nine = [0; 92 + 9 * 32];
    nine[..92].copy_from_slice(&bytes[..92]);
    nine[20] = 9;
    nine[28] = 10;
    for (index, digest) in (0..9).zip(nine[92..].as_chunks_mut::<32>().0) {
        digest.fill(index);
    }
    assert_eq!(reject(&nine), Some(Error::History));
    for (offset, value, expected) in [
        (3, 0, Error::Format),
        (15, 0, Error::Format),
        (19, 2, Error::Format),
        (16, 4, Error::Route),
        (17, 0, Error::Route),
        (18, 0, Error::Route),
        (28, 0, Error::Record),
        (36, 255, Error::Record),
        (43, 0, Error::Record),
        (20, 1, Error::Length),
        (20, 3, Error::Length),
        (20, 9, Error::History),
        (28, 2, Error::History),
        (11, 99, Error::History),
    ] {
        let mut changed = bytes;
        *changed.get_mut(offset).ok_or("offset")? = value;
        assert_eq!(reject(&changed), Some(expected), "offset {offset}");
    }
    for duplicate in [0xbb, 0xcc] {
        let mut changed = bytes;
        changed[124..].fill(duplicate);
        assert_eq!(reject(&changed), Some(Error::History));
    }
    Ok(())
}

#[test]
fn restored_policy_and_clock() -> Check {
    let mut slot =
        Slot::restore(FILE, &decode_hex::<156>(HEX)?, &decode_hex(SEAL)?).map_err(|_| "revoked")?;
    let probe = |slot: &mut Slot<'_>, now| {
        slot.preflight(now, FILE, KeyInput::Raw(&[]), 1088, 32)
            .err()
    };
    assert_eq!(probe(&mut slot, 120), Some(SlotError::ClockRollback));
    assert_eq!(probe(&mut slot, 121), Some(SlotError::Revoked));
    assert_eq!(
        slot.update(121, FILE, 7, record(8, 0xaa)),
        Err(SlotError::Retired)
    );
    assert_eq!(slot.update(121, FILE, 7, record(u64::MAX, 0xdd)), Ok(()));
    let state = slot.state_id();
    for (now, error) in [
        (255, SlotError::Stale),
        (300, SlotError::Expired),
        (u64::MAX, SlotError::Expired),
    ] {
        let old = slot.checkpoint();
        assert_eq!(probe(&mut slot, now).as_ref(), Some(&error));
        let latest = slot.checkpoint();
        assert_ne!(old.seal(), latest.seal());
        assert_eq!(slot.state_id(), state);
        assert_eq!(
            Slot::restore(FILE, old.as_bytes(), &latest.seal()).err(),
            Some(Error::Seal)
        );
        slot = Slot::restore(FILE, latest.as_bytes(), &latest.seal()).map_err(|_| "clock")?;
        assert_eq!(slot.state_id(), state);
        assert_eq!(probe(&mut slot, now - 1), Some(SlotError::ClockRollback));
        assert_eq!(probe(&mut slot, now).as_ref(), Some(&error));
    }
    assert_eq!(slot.revoke(FILE, u64::MAX), Ok(()));
    Ok(())
}
