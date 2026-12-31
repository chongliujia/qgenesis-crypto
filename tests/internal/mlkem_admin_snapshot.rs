//! A63. Independent encoding of the two public administrator fixtures.

use super::super::super::admin::snapshot::Error as SnapshotError;
use super::{
    Action, Administrator, Auth, B, Check, Error, Grant, Key, ML, MlDsa, MlKem, Policy, ROUTE,
    Route, Samples, Scheme, Successor, decode_hex, initial, key, provision,
};
use crate::{
    sha3::sha3_256,
    slh::{Shape, SlhDsa},
};

// A63.2, assembled by hand. Raw public key and complete snapshot digests
// were calculated with OpenSSL 3.5.9, independently of the Rust encoder.
const HEX: &str = concat!(
    "51474131",
    "0201020c0b",
    "0000000000000002",
    "000000000000005a",
    "00000000000000fa",
    "9f288c9f51ec8e2aab79493fe9de06d9e863adc8b529cddf267146f18cc421ca",
    "726563697069656e742d3031",
    "5147582f46494c452f7631",
    "02",
    "000000000000007b",
    "01",
    "5d535ebf4a9f3782b61a54f75ad2a8987b728138fbe03ab634d53ada63787a14",
);
const SEAL: &str = "982921525283410fc71e2b0342d777bb81aff2513f8ec772f9c4e23bdc27ec46";

fn reopen<'a>(
    pk: &'a [u8],
    bytes: &[u8],
    seal: &[u8; 32],
) -> Result<Administrator<'a>, SnapshotError> {
    Administrator::restore(ROUTE, Grant::Install, ML, key(2, pk), bytes, seal)
}

#[test]
fn canonical_revoked_admin() -> Check {
    let old = Samples::read()?;
    let next = Successor::read()?;
    let raw = decode_hex::<130>(HEX)?;
    let seal = decode_hex(SEAL)?;
    let mut admin = provision(&old.pk, Grant::Install)?;
    assert_eq!(admin.rotate(123, 1, key(2, &next.pk)), Ok(()));
    let enabled = admin.checkpoint();
    assert_eq!(admin.change(2, Action::Revoke), Ok(()));
    let revoked = admin.checkpoint();
    assert_eq!(revoked.as_bytes(), raw);
    assert_eq!(revoked.seal(), seal);
    assert_eq!(
        reopen(&next.pk, enabled.as_bytes(), &seal).err(),
        Some(SnapshotError::Seal)
    );

    let mut restored = reopen(&next.pk, &raw, &seal).map_err(|_| "revoked")?;
    assert_eq!(restored.checkpoint().as_bytes(), raw);
    assert_eq!(
        restored.change(2, Action::Resume),
        Err(Error::Authority(Auth::Revoked))
    );
    let mut slot = initial(ROUTE)?;
    assert_eq!(
        restored.apply(&mut slot, 123, &old.install.message, &next.install),
        Err(Error::Authority(Auth::Revoked))
    );
    assert_eq!(
        restored.rotate(123, 2, key(3, &old.pk)),
        Err(Error::Authority(Auth::Retired))
    );
    assert_eq!(restored.checkpoint().seal(), seal);
    Ok(())
}

#[test]
fn signed_commands_after_restore() -> Check {
    let old = Samples::read()?;
    let next = Successor::read()?;
    let mut admin = provision(&old.pk, Grant::Install)?;
    assert_eq!(admin.rotate(121, 1, key(2, &next.pk)), Ok(()));
    assert_eq!(admin.change(2, Action::Suspend), Ok(()));
    let paused = admin.checkpoint();
    let mut admin = reopen(&next.pk, paused.as_bytes(), &paused.seal()).map_err(|_| "paused")?;
    let mut slot = initial(ROUTE)?;
    let command = &old.install.message;
    assert_eq!(
        admin.apply(&mut slot, 122, command, &next.install),
        Err(Error::Authority(Auth::Suspended))
    );
    assert_eq!(admin.change(2, Action::Resume), Ok(()));
    assert_eq!(
        admin.apply(&mut slot, 122, command, &old.install.signature),
        Err(super::BAD_SIG)
    );
    assert_eq!(admin.apply(&mut slot, 122, command, &next.install), Ok(()));
    let before = admin.checkpoint();
    assert_eq!(
        admin.apply(&mut slot, 123, &old.revoke.message, &next.revoke),
        Err(Error::Permission)
    );
    let denied = admin.checkpoint();
    assert_ne!(before.seal(), denied.seal());
    assert_eq!(slot.state_id(), decode_hex(B)?);

    let mut admin = reopen(&next.pk, denied.as_bytes(), &denied.seal()).map_err(|_| "clock")?;
    // A fresh recipient has not seen 123. Only the restored authority can reject 122.
    let mut another = initial(ROUTE)?;
    assert_eq!(
        admin.apply(&mut another, 122, command, &next.install),
        Err(Error::Authority(Auth::ClockRollback))
    );
    assert_eq!(
        admin.apply(&mut another, 123, command, &next.install),
        Ok(())
    );
    assert_eq!(
        admin.apply(&mut another, 124, &old.revoke.message, &next.revoke),
        Err(Error::Permission)
    );
    assert_eq!(
        admin.apply(&mut another, 250, &old.revoke.message, &next.revoke),
        Err(Error::Authority(Auth::Expired))
    );
    let expired = admin.checkpoint();
    let mut admin = reopen(&next.pk, expired.as_bytes(), &expired.seal()).map_err(|_| "expired")?;
    assert_eq!(
        admin.apply(&mut another, 250, &old.revoke.message, &next.revoke),
        Err(Error::Authority(Auth::Expired))
    );
    Ok(())
}

#[test]
fn rejects_different_configuration() -> Check {
    let old = Samples::read()?;
    let next = Successor::read()?;
    let raw = decode_hex::<130>(HEX)?;
    let seal = decode_hex(SEAL)?;
    let reject = |route, grant, k| Administrator::restore(route, grant, ML, k, &raw, &seal).err();
    for route in [
        Route {
            id: b"recipient-02",
            ..ROUTE
        },
        Route {
            purpose: b"QGX/FILE/v2",
            ..ROUTE
        },
        Route {
            set: MlKem::Kem1024,
            ..ROUTE
        },
        // Same concatenation, distinct label boundary.
        Route {
            id: b"recipient-0",
            purpose: b"1QGX/FILE/v1",
            ..ROUTE
        },
    ] {
        assert_eq!(
            reject(route, Grant::Install, key(2, &next.pk)),
            Some(SnapshotError::Binding)
        );
    }
    for grant in [Grant::Both, Grant::Revoke] {
        assert_eq!(
            reject(ROUTE, grant, key(2, &next.pk)),
            Some(SnapshotError::Binding)
        );
    }
    for k in [
        key(2, &old.pk),
        key(3, &next.pk),
        Key {
            valid: 89..250,
            ..key(2, &next.pk)
        },
        Key {
            valid: 90..251,
            ..key(2, &next.pk)
        },
    ] {
        assert_eq!(
            reject(ROUTE, Grant::Install, k),
            Some(SnapshotError::Binding)
        );
    }
    for (k, err) in [
        (key(2, &[]), Auth::PublicKey),
        (key(0, &next.pk), Auth::Generation),
        (
            Key {
                valid: 90..90,
                ..key(2, &next.pk)
            },
            Auth::Window,
        ),
    ] {
        assert_eq!(
            reject(ROUTE, Grant::Install, k),
            Some(SnapshotError::Configuration(Error::Authority(err)))
        );
    }
    assert_eq!(
        reject(Route { id: &[], ..ROUTE }, Grant::Install, key(2, &next.pk)),
        Some(SnapshotError::Configuration(Error::Policy(Policy::Route)))
    );
    Ok(())
}

#[test]
fn strict_admin_bytes() -> Check {
    let next = Successor::read()?;
    let raw = decode_hex::<130>(HEX)?;
    let seal = decode_hex(SEAL)?;
    let reject = |input: &[u8]| reopen(&next.pk, input, &sha3_256(input)).err();
    for end in 0..raw.len() {
        assert!(reject(raw.get(..end).ok_or("prefix")?).is_some());
    }
    for index in 0..raw.len() {
        let mut changed = raw;
        *changed.get_mut(index).ok_or("offset")? ^= 1;
        assert_eq!(
            reopen(&next.pk, &changed, &seal).err(),
            Some(SnapshotError::Seal)
        );
    }
    for (i, byte, expected) in [
        (0, 0, SnapshotError::Binding),
        (5, 3, SnapshotError::Binding),
        (6, 17, SnapshotError::Binding),
        (88, 3, SnapshotError::State),
        (96, 89, SnapshotError::History),
        (97, 0, SnapshotError::Length),
        (97, 2, SnapshotError::History),
        (97, 9, SnapshotError::History),
    ] {
        let mut changed = raw;
        *changed.get_mut(i).ok_or("offset")? = byte;
        assert_eq!(reject(&changed), Some(expected), "offset {i}");
    }
    let mut same = raw;
    same.copy_within(33..65, 98);
    assert_eq!(reject(&same), Some(SnapshotError::History));
    let mut long = [0; 131];
    long[..130].copy_from_slice(&raw);
    assert_eq!(reject(&long), Some(SnapshotError::Length));
    assert_eq!(
        reopen(&next.pk, &[0; 842], &seal).err(),
        Some(SnapshotError::Length)
    );
    Ok(())
}

#[test]
fn verification_scheme_and_size_bounds() -> Check {
    let route = Route {
        id: &[0],
        purpose: &[255],
        set: MlKem::Kem512,
    };
    let check = |scheme, code, pk: &[u8]| -> Check {
        let admin =
            Administrator::new(route, Grant::Both, scheme, key(1, pk)).map_err(|_| "small")?;
        let snapshot = admin.checkpoint();
        assert_eq!(snapshot.as_bytes().len(), 77);
        assert_eq!(snapshot.as_bytes().get(4..9), Some(&[1, 3, code, 1, 1][..]));
        let restored = Administrator::restore(
            route,
            Grant::Both,
            scheme,
            key(1, pk),
            snapshot.as_bytes(),
            &snapshot.seal(),
        )
        .map_err(|_| "minimum")?;
        assert_eq!(restored.checkpoint().as_bytes(), snapshot.as_bytes());
        Ok(())
    };
    check(Scheme::Ml(MlDsa::Dsa44), 1, &[0; 1312])?;
    check(ML, 2, &[0; 1952])?;
    check(Scheme::Ml(MlDsa::Dsa87), 3, &[0; 2592])?;
    for (shape, size, tag) in [
        (Shape::S128, 32, 1),
        (Shape::F128, 32, 2),
        (Shape::S192, 48, 3),
        (Shape::F192, 48, 4),
        (Shape::S256, 64, 5),
        (Shape::F256, 64, 6),
    ] {
        let pk = [0; 64].get(..size).ok_or("size")?;
        let sha = Scheme::Slh(SlhDsa::Sha2(shape));
        let shake = Scheme::Slh(SlhDsa::Shake(shape));
        check(sha, 16 + tag, pk)?;
        check(shake, 32 + tag, pk)?;
        let admin = Administrator::new(route, Grant::Revoke, sha, key(1, pk)).map_err(|_| "SLH")?;
        let snapshot = admin.checkpoint();
        assert_eq!(
            Administrator::restore(
                route,
                Grant::Revoke,
                shake,
                key(1, pk),
                snapshot.as_bytes(),
                &snapshot.seal()
            )
            .err(),
            Some(SnapshotError::Binding)
        );
    }
    Ok(())
}

#[test]
fn full_history_survives_restore() -> Check {
    let route = Route {
        id: &[0; 255],
        purpose: &[255; 255],
        set: MlKem::Kem1024,
    };
    let scheme = Scheme::Slh(SlhDsa::Shake(Shape::S128));
    let keys = core::array::from_fn::<_, 10, _>(|i| [i.to_le_bytes()[0]; 32]);
    let [first, rotations @ .., current, last] = &keys;
    let mut admin =
        Administrator::new(route, Grant::Revoke, scheme, key(1, first)).map_err(|_| "full")?;
    for (pk, old) in rotations.iter().zip(1_u64..) {
        assert_eq!(admin.rotate(100, old, key(old + 1, pk)), Ok(()));
    }
    assert_eq!(admin.rotate(101, 8, key(9, current)), Ok(()));
    let full = admin.checkpoint();
    let bytes = full.as_bytes();
    assert_eq!(bytes.len(), 841);
    let restore = |data: &[u8], seal: &[u8; 32]| {
        Administrator::restore(route, Grant::Revoke, scheme, key(9, current), data, seal)
    };
    let mut restored = restore(bytes, &full.seal()).map_err(|_| "maximum")?;
    assert_eq!(restored.checkpoint().as_bytes(), bytes);
    for pk in core::iter::once(first).chain(rotations) {
        assert_eq!(
            restored.rotate(101, 9, key(10, pk)),
            Err(Error::Authority(Auth::Retired))
        );
    }
    assert_eq!(
        restored.rotate(101, 9, key(10, last)),
        Err(Error::Authority(Auth::HistoryFull))
    );
    let mut dup: [u8; 841] = bytes.try_into().map_err(|_| "size")?;
    dup.copy_within(585..617, 809);
    assert_eq!(
        restore(&dup, &sha3_256(&dup)).err(),
        Some(SnapshotError::History)
    );
    Ok(())
}
