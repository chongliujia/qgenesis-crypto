//! Fixed external signatures over exact QGU1 messages. Expected public
//! registration IDs were computed separately with OpenSSL, not by Slot.

use super::{Error, Policy, admin::Grant, parse};
use crate::{
    poly::{
        MlDsa,
        mlkem::{
            preflight::KeyInput,
            recipient::{MlKem, Record, Route, Slot, sync::Comparison},
        },
    },
    tests::decode_hex,
    verification::{Action, Error as Auth, Key, KeySlot, Scheme},
};

type Check<T = ()> = Result<T, &'static str>;
const ROUTE: Route<'static> = Route {
    id: b"recipient-01",
    purpose: b"QGX/FILE/v1",
    set: MlKem::Kem768,
};
const A: &str = "01900e809e4e8c324e54e63a503e8171405ccd1cbb7fe05e8dfbbf9f598c2960";
const B: &str = "e4b001f3a0bebdc08c1ba7115e8020ea0e58434b5453fedab7da8debba4f1b48";
const C: &str = "7d9c9a8f589189700e3d2ecc403c2d1bb00001b3750f45310cc7a31ebb60f69f";
const REVOKED_B: &str = "7286e0b08f4ae279860e81012153ac300576b5832b21a65beeffb3143bc290ba";

fn initial(route: Route<'static>) -> Check<Slot<'static>> {
    let record = Record {
        revision: 7,
        hash: decode_hex("84258a6d10d34c966e834aea7b10d2e89714365d98be2755d5f674fce781559c")?,
        valid: 100..200,
        fresh_until: 120,
    };
    Slot::new(route, record).map_err(|_| "initial")
}

struct Signed<const N: usize> {
    message: [u8; N],
    signature: [u8; 3309],
}

impl<const N: usize> Signed<N> {
    fn read(line: Option<&str>) -> Check<Self> {
        let (msg, sig) = line
            .and_then(|l| l.split_once(' '))
            .ok_or("missing command")?;
        Ok(Self {
            message: decode_hex(msg)?,
            signature: decode_hex(sig)?,
        })
    }

    fn apply(&self, slot: &mut Slot<'_>, now: u64, admin: &mut KeySlot<'_>) -> Result<(), Error> {
        slot.apply_signed(now, admin, Grant::Both, &self.message, &self.signature)
    }
}

struct Samples {
    pk: [u8; 1952],
    install: Signed<109>,
    revoke: Signed<45>,
    other: Signed<109>,
}

impl Samples {
    fn read() -> Check<Self> {
        let mut rows = include_str!("../vectors/mlkem-updates.txt").lines();
        let out = Self {
            pk: decode_hex(rows.next().ok_or("key")?)?,
            install: Signed::read(rows.next())?,
            revoke: Signed::read(rows.next())?,
            other: Signed::read(rows.next())?,
        };
        assert_eq!(rows.next(), None);
        Ok(out)
    }

    fn authority(&self, purpose: &'static [u8]) -> Check<KeySlot<'_>> {
        KeySlot::new(
            Scheme::Ml(MlDsa::Dsa65),
            purpose,
            Key {
                generation: 1,
                bytes: &self.pk,
                valid: 90..250,
            },
        )
        .map_err(|_| "authority")
    }

    fn admin(&self) -> Check<KeySlot<'_>> {
        self.authority(b"QGX/DIR/v1")
    }
}

#[test]
fn exact_command_layout() -> Check {
    let data = Samples::read()?;
    for msg in [&data.install.message[..], &data.revoke.message[..]] {
        assert!(parse(msg).is_ok());
        for end in 0..msg.len() {
            assert_eq!(
                parse(msg.get(..end).ok_or("prefix")?).err(),
                Some(Error::Encoding)
            );
        }
        let mut bytes = [0_u8; 110];
        bytes
            .get_mut(..msg.len())
            .ok_or("length")?
            .copy_from_slice(msg);
        assert_eq!(
            parse(bytes.get(..=msg.len()).ok_or("suffix")?).err(),
            Some(Error::Encoding)
        );
        for i in 0..5 {
            let mut changed = bytes;
            *changed.get_mut(i).ok_or("field")? ^= 0x80;
            assert_eq!(
                parse(changed.get(..msg.len()).ok_or("body")?).err(),
                Some(Error::Encoding)
            );
        }
    }
    let mut short = data.revoke.message;
    short[4] = 1;
    assert_eq!(parse(&short).err(), Some(Error::Encoding));
    let mut long = data.install.message;
    long[4] = 2;
    assert_eq!(parse(&long).err(), Some(Error::Encoding));
    Ok(())
}

#[test]
fn parent_and_revision_are_separate_checks() -> Check {
    // Exercise the policy on decoded fields only. These synthetic commands
    // have no signatures and cannot be submitted as authenticated updates.
    let data = Samples::read()?;
    let mut slot = initial(ROUTE)?;
    let mut install = parse(&data.install.message).map_err(|_| "install")?;
    assert_eq!(install.check_parent(&slot), Ok(()));
    install.expected = 8;
    assert_eq!(
        install.check_parent(&slot),
        Err(Error::Policy(Policy::Revision))
    );
    assert_eq!(
        data.install.apply(&mut slot, 121, &mut data.admin()?),
        Ok(())
    );
    assert_eq!(
        data.revoke.apply(&mut slot, 122, &mut data.admin()?),
        Ok(())
    );
    let mut revoke = parse(&data.revoke.message).map_err(|_| "revoke")?;
    assert_eq!(revoke.check_parent(&slot), Err(Error::Parent));
    revoke.parent = decode_hex(REVOKED_B)?;
    assert_eq!(revoke.check_parent(&slot), Err(Error::AlreadyRevoked));
    Ok(())
}

#[test]
fn authenticated_bytes_only() -> Check {
    let data = Samples::read()?;
    let mut admin = data.admin()?;
    let mut slot = initial(ROUTE)?;
    let sig = &data.install.signature;
    for n in [0, 44, 46, 108, 110] {
        let msg = [0_u8; 110];
        assert_eq!(
            slot.apply_signed(
                121,
                &mut admin,
                Grant::Both,
                msg.get(..n).ok_or("length")?,
                sig
            ),
            Err(Error::Encoding)
        );
    }
    // Include the tag, parent, previous version, each new field and the last byte.
    for i in [0, 4, 5, 37, 45, 53, 61, 69, 77, 108] {
        let mut changed = data.install.message;
        *changed.get_mut(i).ok_or("offset")? ^= 1;
        assert_eq!(
            slot.apply_signed(121, &mut admin, Grant::Both, &changed, sig),
            Err(Error::Authority(Auth::InvalidSignature))
        );
    }
    let mut wrong = data.install.signature;
    wrong[0] ^= 1;
    for bad in [&wrong[..], &data.other.signature, &[]] {
        assert_eq!(
            slot.apply_signed(121, &mut admin, Grant::Both, &data.install.message, bad),
            Err(Error::Authority(Auth::InvalidSignature))
        );
    }
    assert_eq!(slot.state_id(), decode_hex(A)?);
    assert_eq!(
        data.install.apply(&mut slot, 120, &mut admin),
        Err(Error::Policy(Policy::ClockRollback))
    );
    assert_eq!(data.install.apply(&mut slot, 121, &mut admin), Ok(()));
    assert_eq!(slot.state_id(), decode_hex(B)?);
    Ok(())
}

#[test]
fn authority_and_target_scope() -> Check {
    let data = Samples::read()?;
    let mut slot = initial(ROUTE)?;
    let mut wrong_context = data.authority(b"QGX/TX/v1")?;
    assert_eq!(
        data.install.apply(&mut slot, 121, &mut wrong_context),
        Err(Error::Authority(Auth::Purpose))
    );
    let mut admin = data.admin()?;
    for other in [
        Route {
            id: b"recipient-02",
            ..ROUTE
        },
        Route {
            purpose: b"QGX/FILE/v2",
            ..ROUTE
        },
        Route {
            set: MlKem::Kem512,
            ..ROUTE
        },
    ] {
        let mut different = initial(other)?;
        let before = different.state_id();
        assert_eq!(
            data.install.apply(&mut different, 121, &mut admin),
            Err(Error::Parent)
        );
        assert_eq!(different.state_id(), before);
    }
    assert_eq!(admin.change(1, Action::Suspend), Ok(()));
    assert_eq!(
        data.install.apply(&mut slot, 121, &mut admin),
        Err(Error::Authority(Auth::Suspended))
    );
    assert_eq!(admin.change(1, Action::Revoke), Ok(()));
    assert_eq!(
        data.install.apply(&mut slot, 121, &mut admin),
        Err(Error::Authority(Auth::Revoked))
    );
    assert_eq!(
        data.install.apply(&mut slot, 250, &mut data.admin()?),
        Err(Error::Authority(Auth::Expired))
    );
    assert_eq!(slot.state_id(), decode_hex(A)?);
    Ok(())
}

#[test]
fn signed_window_and_replay() -> Check {
    let data = Samples::read()?;
    let mut admin = data.admin()?;
    let mut slot = initial(ROUTE)?;
    assert_eq!(
        data.install.apply(&mut slot, 120, &mut admin),
        Err(Error::Policy(Policy::NotYetValid))
    );
    assert_eq!(slot.state_id(), decode_hex(A)?);
    assert_eq!(data.install.apply(&mut slot, 121, &mut admin), Ok(()));
    assert_eq!(
        data.install.apply(&mut slot, 121, &mut admin),
        Err(Error::Parent)
    );
    assert_eq!(slot.state_id(), decode_hex(B)?);
    let key = include_str!("../vectors/mlkem-check.txt")
        .lines()
        .find_map(|s| s.strip_prefix("768 10 142 true "))
        .ok_or("tc142")?;
    let raw = decode_hex::<1184>(key)?;
    let preflight = |slot: &mut Slot<'_>, now| {
        slot.preflight(now, ROUTE, KeyInput::Raw(&raw), 1088, 32)
            .map(|checked| *checked.key().hash())
    };
    assert_eq!(
        preflight(&mut slot, 121),
        Ok(decode_hex(
            "5ed9704309165d4687d1e66e4562ef96727b94c376f5794f43dad314111bd4ae"
        )?)
    );
    let before = slot.checkpoint();
    assert_eq!(data.revoke.apply(&mut slot, 122, &mut admin), Ok(()));
    assert_eq!(
        data.revoke.apply(&mut slot, 122, &mut admin),
        Err(Error::Parent)
    );
    assert_eq!(slot.state_id(), decode_hex(REVOKED_B)?);
    let after = slot.checkpoint();
    let mut restored = Slot::recover(ROUTE, [before.as_bytes(), after.as_bytes()], &after.seal())
        .map_err(|_| "restore")?;
    assert_eq!(preflight(&mut restored, 122), Err(Policy::Revoked));
    assert_eq!(
        data.install.apply(&mut restored, 123, &mut admin),
        Err(Error::Parent)
    );
    let mut late = initial(ROUTE)?;
    assert_eq!(
        data.install.apply(&mut late, 180, &mut admin),
        Err(Error::Policy(Policy::Stale))
    );
    assert_eq!(late.state_id(), decode_hex(A)?);
    Ok(())
}

#[test]
fn two_devices_out_of_order() -> Check {
    let data = Samples::read()?;
    let (mut left, mut right) = (initial(ROUTE)?, initial(ROUTE)?);
    let (mut first, mut second) = (data.admin()?, data.admin()?);
    assert_eq!(data.install.apply(&mut left, 121, &mut first), Ok(()));
    assert_eq!(
        data.revoke.apply(&mut right, 122, &mut second),
        Err(Error::Parent)
    );
    assert_eq!(right.state_id(), decode_hex(A)?);
    assert_eq!(right.summary().compare(&left.summary()), Comparison::Behind);
    assert_eq!(left.summary().compare(&right.summary()), Comparison::Ahead);
    assert_eq!(data.install.apply(&mut right, 123, &mut second), Ok(()));
    assert_eq!(
        left.summary().compare(&right.summary()),
        Comparison::Aligned
    );
    assert_ne!(left.checkpoint().seal(), right.checkpoint().seal());
    assert_eq!(data.revoke.apply(&mut left, 124, &mut first), Ok(()));
    assert_eq!(
        left.summary().compare(&right.summary()),
        Comparison::Different
    );
    assert_eq!(data.revoke.apply(&mut right, 125, &mut second), Ok(()));
    assert_eq!(
        left.summary().compare(&right.summary()),
        Comparison::Aligned
    );
    assert_eq!(right.state_id(), decode_hex(REVOKED_B)?);
    assert_ne!(left.checkpoint().seal(), right.checkpoint().seal());
    Ok(())
}

#[test]
fn conflicting_signed_branches() -> Check {
    let data = Samples::read()?;
    let (mut left, mut right) = (initial(ROUTE)?, initial(ROUTE)?);
    let (mut first, mut second) = (data.admin()?, data.admin()?);
    assert_eq!(data.install.apply(&mut left, 121, &mut first), Ok(()));
    assert_eq!(data.other.apply(&mut right, 121, &mut second), Ok(()));
    assert_eq!(left.state_id(), decode_hex(B)?);
    assert_eq!(right.state_id(), decode_hex(C)?);
    assert_eq!(left.summary().revision, 8);
    assert_eq!(right.summary().revision, 8);
    assert_eq!(
        left.summary().compare(&right.summary()),
        Comparison::Different
    );
    assert_eq!(
        data.revoke.apply(&mut right, 122, &mut second),
        Err(Error::Parent)
    );
    assert_eq!(
        data.other.apply(&mut left, 122, &mut first),
        Err(Error::Parent)
    );
    assert_eq!(
        data.install.apply(&mut right, 122, &mut second),
        Err(Error::Parent)
    );
    assert_eq!(left.state_id(), decode_hex(B)?);
    assert_eq!(right.state_id(), decode_hex(C)?);
    Ok(())
}

#[path = "mlkem_admin.rs"]
mod admin;
