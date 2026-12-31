//! A59. External public signatures for the same two directory commands.

use super::super::admin::Administrator;
use super::{
    A, Action, Auth, B, Check, Error, Grant, Key, MlDsa, MlKem, Policy, REVOKED_B, ROUTE, Route,
    Samples, Scheme, decode_hex, initial,
};

const ML: Scheme = Scheme::Ml(MlDsa::Dsa65);
const BAD_SIG: Error = Error::Authority(Auth::InvalidSignature);

struct Successor {
    pk: [u8; 1952],
    install: [u8; 3309],
    revoke: [u8; 3309],
}

impl Successor {
    fn read() -> Check<Self> {
        let mut lines = include_str!("../vectors/mlkem-admin.txt").lines();
        let next = Self {
            pk: decode_hex(lines.next().ok_or("key")?)?,
            install: decode_hex(lines.next().ok_or("install")?)?,
            revoke: decode_hex(lines.next().ok_or("revoke")?)?,
        };
        assert_eq!(lines.next(), None);
        Ok(next)
    }
}

fn key(generation: u64, bytes: &[u8]) -> Key<'_> {
    Key {
        generation,
        bytes,
        valid: 90..250,
    }
}

fn provision(pk: &[u8], grant: Grant) -> Check<Administrator<'_>> {
    Administrator::new(ROUTE, grant, ML, key(1, pk)).map_err(|_| "administrator")
}

#[test]
fn route_and_operation_scope() -> Check {
    let old = Samples::read()?;
    let mut slot = initial(ROUTE)?;
    let install = &old.install;
    let revoke = &old.revoke;
    for route in [
        Route { id: b"", ..ROUTE },
        Route {
            purpose: &[0; 256],
            ..ROUTE
        },
    ] {
        assert_eq!(
            Administrator::new(route, Grant::Both, ML, key(1, &old.pk)).err(),
            Some(Error::Policy(Policy::Route))
        );
    }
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
            set: MlKem::Kem512,
            ..ROUTE
        },
    ] {
        let mut other = Administrator::new(route, Grant::Both, ML, key(1, &old.pk))
            .map_err(|_| "other route")?;
        // This signature and parent *do* match the target. Only the scope differs.
        assert_eq!(
            other.apply(&mut slot, 121, &install.message, &install.signature),
            Err(Error::Policy(Policy::Route))
        );
    }
    let mut installer = provision(&old.pk, Grant::Install)?;
    let mut revoker = provision(&old.pk, Grant::Revoke)?;
    assert_eq!(
        installer.apply(&mut slot, 120, &install.message, &install.signature),
        Err(Error::Policy(Policy::ClockRollback))
    );
    assert_eq!(
        revoker.apply(&mut slot, 121, &install.message, &revoke.signature),
        Err(BAD_SIG)
    );
    assert_eq!(
        revoker.apply(&mut slot, 121, &install.message, &install.signature),
        Err(Error::Permission)
    );
    assert_eq!(slot.state_id(), decode_hex(A)?);
    assert_eq!(
        installer.apply(&mut slot, 121, &install.message, &install.signature),
        Ok(())
    );
    assert_eq!(
        installer.apply(&mut slot, 122, &revoke.message, &revoke.signature),
        Err(Error::Permission)
    );
    assert_eq!(slot.state_id(), decode_hex(B)?);
    assert_eq!(
        revoker.apply(&mut slot, 122, &revoke.message, &revoke.signature),
        Ok(())
    );
    assert_eq!(slot.state_id(), decode_hex(REVOKED_B)?);
    Ok(())
}

#[test]
fn cross_signed_rotation() -> Check {
    let old = Samples::read()?;
    let next = Successor::read()?;
    assert_ne!(old.pk, next.pk);
    let mut admin = provision(&old.pk, Grant::Both)?;
    let mut first = initial(ROUTE)?;
    let mut second = initial(ROUTE)?;
    let install = &old.install;
    let revoke = &old.revoke;
    assert_eq!(
        admin.apply(&mut first, 121, &install.message, &next.install),
        Err(BAD_SIG)
    );
    assert_eq!(
        admin.apply(&mut first, 121, &install.message, &install.signature),
        Ok(())
    );
    assert_eq!(
        admin.apply(&mut first, 121, &revoke.message, &next.revoke),
        Err(BAD_SIG)
    );
    assert_eq!(
        admin.apply(&mut first, 121, &revoke.message, &revoke.signature),
        Ok(())
    );
    assert_eq!(admin.rotate(122, 1, key(2, &next.pk)), Ok(()));
    assert_eq!(second.state_id(), decode_hex(A)?);
    assert_eq!(
        admin.apply(&mut second, 122, &install.message, &install.signature),
        Err(BAD_SIG)
    );
    assert_eq!(
        admin.apply(&mut second, 122, &install.message, &next.install),
        Ok(())
    );
    assert_eq!(
        admin.apply(&mut second, 122, &revoke.message, &revoke.signature),
        Err(BAD_SIG)
    );
    assert_eq!(
        admin.apply(&mut second, 122, &revoke.message, &next.revoke),
        Ok(())
    );
    assert_eq!(first.state_id(), decode_hex(REVOKED_B)?);
    assert_eq!(first.state_id(), second.state_id());
    Ok(())
}

#[test]
fn suspended_revoked_and_retired_authorities() -> Check {
    let old = Samples::read()?;
    let next = Successor::read()?;
    let mut admin = provision(&old.pk, Grant::Install)?;
    let mut slot = initial(ROUTE)?;
    let body = &old.install.message;
    assert_eq!(admin.change(1, Action::Suspend), Ok(()));
    assert_eq!(
        admin.apply(&mut slot, 121, body, &old.install.signature),
        Err(Error::Authority(Auth::Suspended))
    );
    assert_eq!(admin.change(1, Action::Resume), Ok(()));
    assert_eq!(admin.change(1, Action::Revoke), Ok(()));
    assert_eq!(
        admin.rotate(122, 1, key(2, &[])),
        Err(Error::Authority(Auth::PublicKey))
    );
    assert_eq!(
        admin.rotate(121, 1, key(2, &next.pk)),
        Err(Error::Authority(Auth::ClockRollback))
    );
    assert_eq!(
        admin.apply(&mut slot, 122, body, &old.install.signature),
        Err(Error::Authority(Auth::Revoked))
    );
    assert_eq!(admin.rotate(122, 1, key(2, &next.pk)), Ok(()));
    assert_eq!(
        admin.change(1, Action::Revoke),
        Err(Error::Authority(Auth::Generation))
    );
    assert_eq!(
        admin.rotate(122, 2, key(3, &old.pk)),
        Err(Error::Authority(Auth::Retired))
    );
    assert_eq!(admin.apply(&mut slot, 122, body, &next.install), Ok(()));
    // The grant survives rotation. Valid signatures cannot expand the role.
    assert_eq!(
        admin.apply(&mut slot, 123, &old.revoke.message, &next.revoke),
        Err(Error::Permission)
    );
    // Rotation consults only the authority clock. The denied command still
    // advanced it, even though the recipient registration did not change.
    assert_eq!(
        admin.rotate(122, 2, key(3, &old.pk)),
        Err(Error::Authority(Auth::ClockRollback))
    );
    assert_eq!(slot.state_id(), decode_hex(B)?);
    Ok(())
}

#[test]
fn bounded_admin_history() -> Check {
    // 10 synthetic public encodings. No signature is inferred from decoding.
    let mut keys = [[0_u8; 1952]; 10];
    for (pk, label) in keys.iter_mut().zip(1_u8..) {
        pk[0] = label;
    }
    let [first, rotations @ .., last] = &keys;
    let mut admin = provision(first, Grant::Revoke)?;
    for (pk, old) in rotations.iter().zip(1_u64..) {
        assert_eq!(admin.rotate(120, old, key(old + 1, pk)), Ok(()));
    }
    assert_eq!(
        admin.rotate(120, 9, key(10, last)),
        Err(Error::Authority(Auth::HistoryFull))
    );
    assert_eq!(
        admin.rotate(120, 9, key(10, first)),
        Err(Error::Authority(Auth::Retired))
    );
    assert_eq!(admin.change(9, Action::Revoke), Ok(()));
    Ok(())
}

#[path = "mlkem_admin_snapshot.rs"]
mod snapshot;

#[path = "mlkem_admin_pair.rs"]
mod pair;
