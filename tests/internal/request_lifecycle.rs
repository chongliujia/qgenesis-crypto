//! R43/L44. One bool per public mark. No random bytes or cryptographic keys.

extern crate std;

use crate::poly::{MlDsa::*, ntt::matrix::MlKem::*};
use crate::requests::{
    Error,
    Field::{self, *},
    KemOperation as Kem, Plan, SignatureOperation as Sig,
};
use crate::slh::{Shape::*, SlhDsa::*};
use std::{
    boxed::Box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};

// Expected fields, widths and lower bounds are transcribed from T02 and the
// parameter tables, independently of the core's selected plan and SLH layout.
fn each_plan(mut check: impl FnMut(Plan, &'static [Field], usize, usize)) {
    for (set, bits) in [(Kem512, 128), (Kem768, 192), (Kem1024, 256)] {
        check(Plan::kem(set, Kem::Generate), &[KemD, KemZ], 32, bits);
        check(Plan::kem(set, Kem::Encapsulate), &[KemM], 32, bits);
        check(Plan::kem(set, Kem::Decapsulate), &[], 0, 0);
    }
    for (set, bits) in [(Dsa44, 128), (Dsa65, 192), (Dsa87, 256)] {
        check(Plan::ml_dsa(set, Sig::Generate), &[DsaXi], 32, bits);
        check(Plan::ml_dsa(set, Sig::RandomizedSign), &[DsaRnd], 32, bits);
        check(Plan::ml_dsa(set, Sig::DeterministicSign), &[], 0, 0);
        check(Plan::ml_dsa(set, Sig::Verify), &[], 0, 0);
    }
    for (shape, n, bits) in [
        (S128, 16, 128),
        (F128, 16, 128),
        (S192, 24, 192),
        (F192, 24, 192),
        (S256, 32, 256),
        (F256, 32, 256),
    ] {
        for set in [Sha2(shape), Shake(shape)] {
            check(
                Plan::slh_dsa(set, Sig::Generate),
                &[SlhSkSeed, SlhSkPrf, SlhPkSeed],
                n,
                bits,
            );
            check(
                Plan::slh_dsa(set, Sig::RandomizedSign),
                &[SlhAddrnd],
                n,
                bits,
            );
            check(Plan::slh_dsa(set, Sig::DeterministicSign), &[], 0, 0);
            check(Plan::slh_dsa(set, Sig::Verify), &[], 0, 0);
        }
    }
}

#[derive(Clone, Copy)]
enum Event {
    Normal,
    Failed(usize, usize),
    Short(usize, usize),
    Excess(usize),
    RejectFinal,
    Unwind,
}

#[derive(Debug, Eq, PartialEq)]
enum Failure {
    Plan(Error),
    Final,
}

#[derive(Default)]
struct Trace {
    marks: [[bool; 32]; 3],
    calls: [Option<(Field, usize)>; 3],
    attempted: usize,
    final_checks: usize,
    before_cleanup: [usize; 3],
    cleanups: usize,
    deliveries: usize,
}

struct Guard<'a>(&'a mut Trace);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        for (row, count) in self.0.marks.iter_mut().zip(&mut self.0.before_cleanup) {
            *count = row.iter().filter(|&&mark| mark).count();
            row.fill(false);
        }
        self.0.cleanups += 1;
    }
}

impl Guard<'_> {
    fn report(&mut self, event: Event, field: Field, width: usize) -> Option<usize> {
        let index = self.0.attempted;
        self.0.attempted += 1;
        *self.0.calls.get_mut(index)? = Some((field, width));
        let written = match event {
            Event::Failed(i, count) | Event::Short(i, count) if i == index => count,
            Event::Unwind if index == 1 => 7,
            _ => width,
        };
        self.0.marks.get_mut(index)?.get_mut(..written)?.fill(true);
        match event {
            Event::Failed(i, _) if i == index => None,
            Event::Excess(i) if i == index => Some(usize::MAX),
            Event::Unwind if index == 1 => resume_unwind(Box::new("public marker stop")),
            _ => Some(written),
        }
    }
}

const ORIGINAL: [usize; 2] = [77, 88];

fn run(
    plan: &Plan,
    bits: usize,
    event: Event,
    trace: &mut Trace,
    receipt: &mut [usize; 2],
) -> Result<(), Failure> {
    let candidate = {
        let mut guard = Guard(trace);
        plan.check(bits, |field, size| guard.report(event, field, size))
            .map_err(Failure::Plan)?;
        guard.0.final_checks += 1;
        if matches!(event, Event::RejectFinal) {
            return Err(Failure::Final);
        }
        let total = guard.0.marks.iter().flatten().filter(|&&m| m).count();
        [guard.0.attempted, total]
    };
    // The caller sees one receipt only after the temporary marks are gone.
    assert_eq!(trace.cleanups, 1);
    assert_eq!(trace.marks, [[false; 32]; 3]);
    *receipt = candidate;
    trace.deliveries += 1;
    Ok(())
}

impl Trace {
    #[track_caller]
    fn check(&self, fields: &[Field], width: usize, last_written: usize) {
        let mut expected = [None; 3];
        let mut counts = [0; 3];
        for (i, ((call, count), &field)) in
            expected.iter_mut().zip(&mut counts).zip(fields).enumerate()
        {
            *call = Some((field, width));
            *count = if i + 1 == fields.len() {
                last_written
            } else {
                width
            };
        }
        assert_eq!(self.attempted, fields.len());
        assert_eq!(self.calls, expected);
        assert_eq!(self.before_cleanup, counts);
        assert_eq!(self.cleanups, 1);
        assert_eq!(self.marks, [[false; 32]; 3]);
    }
}

#[test]
fn exact_plans_and_single_delivery() {
    let mut totals = [0; 3];
    each_plan(|plan, fields, width, bits| {
        let mut trace = Trace::default();
        let mut receipt = ORIGINAL;
        assert_eq!(
            run(&plan, bits, Event::Normal, &mut trace, &mut receipt),
            Ok(())
        );
        trace.check(fields, width, width);
        assert_eq!(trace.final_checks, 1);
        assert_eq!(trace.deliveries, 1);
        assert_eq!(receipt, [fields.len(), fields.len() * width]);
        totals[0] += 1;
        totals[1] += trace.attempted;
        totals[2] += receipt[1];
    });
    assert_eq!(totals, [69, 63, 1632]);
}

#[test]
fn strength_checked_before_first_request() {
    let mut checked = 0;
    each_plan(|plan, fields, _, bits| {
        if fields.is_empty() {
            return;
        }
        let mut trace = Trace::default();
        let mut receipt = ORIGINAL;
        assert_eq!(
            run(&plan, bits - 1, Event::Normal, &mut trace, &mut receipt),
            Err(Failure::Plan(Error::Strength))
        );
        trace.check(&[], 0, 0);
        assert_eq!(
            (trace.final_checks, trace.deliveries, receipt),
            (0, 0, ORIGINAL)
        );
        checked += 1;
    });
    assert_eq!(checked, 36);
}

#[test]
fn failures_at_every_position() {
    let mut totals = [0; 3];
    each_plan(|plan, fields, width, bits| {
        for (index, _) in fields.iter().enumerate() {
            // Include exactly the requests up to and including the failed one.
            let (prefix, _) = fields.split_at(index + 1);
            let reject = |event, written, error| {
                let mut trace = Trace::default();
                let mut receipt = ORIGINAL;
                assert_eq!(
                    run(&plan, bits, event, &mut trace, &mut receipt),
                    Err(Failure::Plan(error))
                );
                trace.check(prefix, width, written);
                assert_eq!(
                    (trace.final_checks, trace.deliveries, receipt),
                    (0, 0, ORIGINAL)
                );
            };
            for count in 0..=width {
                reject(Event::Failed(index, count), count, Error::Source);
                totals[0] += 1;
            }
            for count in 0..width {
                reject(Event::Short(index, count), count, Error::Count);
                totals[1] += 1;
            }
            reject(Event::Excess(index), width, Error::Count);
            totals[2] += 1;
        }
    });
    assert_eq!(totals, [1695, 1632, 63]);
}

#[test]
fn final_rejection_preserves_receipt() {
    let mut checked = 0;
    each_plan(|plan, fields, width, bits| {
        let mut trace = Trace::default();
        let mut receipt = ORIGINAL;
        assert_eq!(
            run(&plan, bits, Event::RejectFinal, &mut trace, &mut receipt),
            Err(Failure::Final)
        );
        trace.check(fields, width, width);
        assert_eq!(
            (trace.final_checks, trace.deliveries, receipt),
            (1, 0, ORIGINAL)
        );
        checked += 1;
    });
    assert_eq!(checked, 69);
}

#[test]
fn new_operation_reuses_only_cleared_marks() {
    let mut trace = Trace::default();
    let mut receipt = ORIGINAL;
    let pair = Plan::kem(Kem512, Kem::Generate);
    assert_eq!(
        run(&pair, 128, Event::Failed(1, 32), &mut trace, &mut receipt),
        Err(Failure::Plan(Error::Source))
    );
    trace.check(&[KemD, KemZ], 32, 32);
    assert_eq!(
        (trace.final_checks, trace.deliveries, receipt),
        (0, 0, ORIGINAL)
    );

    // Reset the instrumentation, leaving the same storage and receipt in place.
    trace.attempted = 0;
    trace.cleanups = 0;
    trace.calls.fill(None);
    let single = Plan::ml_dsa(Dsa44, Sig::Generate);
    assert_eq!(
        run(&single, 192, Event::Normal, &mut trace, &mut receipt),
        Ok(())
    );
    trace.check(&[DsaXi], 32, 32);
    assert_eq!(
        (trace.final_checks, trace.deliveries, receipt),
        (1, 1, [1, 32])
    );
}

#[test]
fn unwind_after_partial_second_field() {
    let plan = Plan::slh_dsa(Shake(S192), Sig::Generate);
    let mut trace = Trace::default();
    let mut receipt = ORIGINAL;
    let result = catch_unwind(AssertUnwindSafe(|| {
        run(&plan, 192, Event::Unwind, &mut trace, &mut receipt)
    }));
    // An unrelated assertion failure or ordinary error must never count.
    let cause = result.err();
    assert_eq!(
        cause.as_ref().and_then(|p| p.downcast_ref::<&str>()),
        Some(&"public marker stop")
    );
    trace.check(&[SlhSkSeed, SlhSkPrf], 24, 7);
    assert_eq!(
        (trace.final_checks, trace.deliveries, receipt),
        (0, 0, ORIGINAL)
    );
}
