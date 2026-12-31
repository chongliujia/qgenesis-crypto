//! R66. Only public status, counters and plan identifiers.

extern crate std;

use super::{Error, Field, Generation, Plan, Source};
use crate::{
    poly::{MlDsa::Dsa65, mlkem::preflight, ntt::matrix::MlKem::*},
    requests::{Error as Contract, KemOperation as Kem, SignatureOperation as Sig},
    slh::{Shape::S192, SlhDsa::Shake},
};
use std::{
    boxed::Box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};

const CURRENT: Generation = Generation {
    provider: 7,
    process: 11,
};
const FORK: Generation = Generation {
    process: 12,
    ..CURRENT
};

#[track_caller]
fn no_calls(
    plan: &Plan,
    current: Generation,
    source: Option<&mut Source>,
    expected: &Result<(), Error>,
) {
    let mut calls = 0;
    let result = plan.check_source(current, source, |_, n| {
        calls += 1;
        Some(n)
    });
    assert_eq!(&result, expected);
    assert_eq!(calls, 0);
}

#[test]
fn empty_plans_ignore_source() {
    for plan in [
        Plan::kem(Kem1024, Kem::Decapsulate),
        Plan::ml_dsa(Dsa65, Sig::DeterministicSign),
        Plan::ml_dsa(Dsa65, Sig::Verify),
        Plan::slh_dsa(Shake(S192), Sig::DeterministicSign),
        Plan::slh_dsa(Shake(S192), Sig::Verify),
    ] {
        no_calls(&plan, CURRENT, None, &Ok(()));
        let mut source = Source::initialized(CURRENT, 0, 1, 7);
        no_calls(&plan, FORK, Some(&mut source), &Ok(()));
        assert!(source.ready);
        source.invalidate();
        no_calls(&plan, CURRENT, Some(&mut source), &Ok(()));
        assert!(!source.ready);
        assert_eq!((source.requests, source.bytes), (1, 7));
    }
}

#[test]
fn unavailable_and_stale_instances() {
    let plan = Plan::kem(Kem768, Kem::Encapsulate);
    no_calls(&plan, CURRENT, None, &Err(Error::Unavailable));
    let mut unhealthy = Source::initialized(CURRENT, 192, 1, 32);
    unhealthy.invalidate();
    no_calls(&plan, FORK, Some(&mut unhealthy), &Err(Error::Unavailable));
    assert_eq!((unhealthy.requests, unhealthy.bytes), (1, 32));

    for changed in [
        FORK,
        Generation {
            provider: 8,
            ..CURRENT
        },
    ] {
        let mut old = Source::initialized(CURRENT, 192, 1, 32);
        no_calls(&plan, changed, Some(&mut old), &Err(Error::Stale));
        no_calls(&plan, CURRENT, Some(&mut old), &Err(Error::Unavailable));
        assert_eq!((old.requests, old.bytes), (1, 32));
        let mut fresh = Source::initialized(changed, 192, 1, 32);
        let result = plan.check_source(changed, Some(&mut fresh), |field, n| {
            assert_eq!((field, n), (Field::KemM, 32));
            Some(n)
        });
        assert_eq!(result, Ok(()));
        assert_eq!((fresh.requests, fresh.bytes), (0, 0));
    }
}

#[test]
fn whole_operation_budget() -> Result<(), preflight::Error> {
    let pair = Kem768.preflight_generation(1184, 2400)?;
    let mut weak = Source::initialized(CURRENT, 191, 0, 0);
    no_calls(
        &pair,
        CURRENT,
        Some(&mut weak),
        &Err(Error::Plan(Contract::Strength)),
    );
    assert!(weak.ready);
    no_calls(&pair, FORK, Some(&mut weak), &Err(Error::Stale));

    for (requests, bytes) in [(1, 64), (2, 63), (1, usize::MAX), (usize::MAX, 63)] {
        let mut short = Source::initialized(CURRENT, 192, requests, bytes);
        no_calls(&pair, CURRENT, Some(&mut short), &Err(Error::Budget));
        assert!(short.ready);
        assert_eq!((short.requests, short.bytes), (requests, bytes));
    }

    // A 64-byte pair, a single 32-byte field and three 24-byte fields.
    let mut source = Source::initialized(CURRENT, 192, 6, 168);
    let mut expected = [
        (Field::KemD, 32),
        (Field::KemZ, 32),
        (Field::DsaRnd, 32),
        (Field::SlhSkSeed, 24),
        (Field::SlhSkPrf, 24),
        (Field::SlhPkSeed, 24),
    ]
    .into_iter();
    for (plan, remaining) in [
        (pair, (4, 104)),
        (Plan::ml_dsa(Dsa65, Sig::RandomizedSign), (3, 72)),
        (Plan::slh_dsa(Shake(S192), Sig::Generate), (0, 0)),
    ] {
        let result = plan.check_source(CURRENT, Some(&mut source), |field, n| {
            assert_eq!(expected.next(), Some((field, n)));
            Some(n)
        });
        assert_eq!(result, Ok(()));
        assert_eq!((source.requests, source.bytes), remaining);
        assert!(source.ready);
    }
    assert_eq!(expected.next(), None);
    let single = Plan::kem(Kem512, Kem::Encapsulate);
    no_calls(&single, CURRENT, Some(&mut source), &Err(Error::Budget));
    Ok(())
}

#[test]
fn partial_reports_retire_source() {
    let plan = Plan::kem(Kem768, Kem::Generate);
    for position in 1..=2 {
        for bad in [None, Some(0), Some(7), Some(31), Some(33), Some(usize::MAX)] {
            let mut source = Source::initialized(CURRENT, 192, 3, 96);
            let mut calls = 0;
            let result = plan.check_source(CURRENT, Some(&mut source), |_, n| {
                calls += 1;
                if calls == position { bad } else { Some(n) }
            });
            let failure = if bad.is_none() {
                Contract::Source
            } else {
                Contract::Count
            };
            assert_eq!(result, Err(Error::Plan(failure)));
            assert_eq!(calls, position);
            assert_eq!((source.requests, source.bytes), (1, 32));
            let single = Plan::kem(Kem768, Kem::Encapsulate);
            no_calls(
                &single,
                CURRENT,
                Some(&mut source),
                &Err(Error::Unavailable),
            );
        }
    }
}

#[test]
fn unwind_consumes_reservation() {
    let plan = Plan::slh_dsa(Shake(S192), Sig::Generate);
    let mut source = Source::initialized(CURRENT, 192, 6, 144);
    let mut calls = 0;
    let result = catch_unwind(AssertUnwindSafe(|| {
        plan.check_source(CURRENT, Some(&mut source), |field, n| {
            calls += 1;
            if field == Field::SlhSkPrf {
                resume_unwind(Box::new("interrupted public report"));
            }
            Some(n)
        })
    }));
    let cause = result.err();
    assert_eq!(
        cause.as_ref().and_then(|p| p.downcast_ref::<&str>()),
        Some(&"interrupted public report")
    );
    assert_eq!(calls, 2);
    assert_eq!((source.requests, source.bytes), (3, 72));
    no_calls(&plan, CURRENT, Some(&mut source), &Err(Error::Unavailable));
}
