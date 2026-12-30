//! Chapter 020. Public counters and marks only. No entropy, keys, or primitives.

#[derive(Debug, Default, PartialEq, Eq)]
struct Trace {
    requested: [usize; 3],
    marked: [usize; 3],
    deliveries: usize,
    receipt: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Script,
    Source,
}

// Each mark stands for one reported byte. A scripted failure specifies the
// zero-based request and how many marks were written before the error.
fn simulate(
    requests: &[usize],
    failure: Option<(usize, usize)>,
    trace: &mut Trace,
) -> Result<(), Failure> {
    if requests.len() > 3
        || requests.iter().any(|n| !(1..=32).contains(n))
        || failure.is_some_and(|(step, count)| requests.get(step).is_none_or(|&n| count > n))
    {
        return Err(Failure::Script);
    }
    let mut total = 0;
    for (index, &size) in requests.iter().enumerate() {
        let mut slots = [false; 32];
        let active = slots.get_mut(..size).ok_or(Failure::Script)?;
        *trace.requested.get_mut(index).ok_or(Failure::Script)? = size;
        let stop = failure.filter(|&(step, _)| step == index);
        let written = stop.map_or(size, |(_, count)| count);
        active.get_mut(..written).ok_or(Failure::Script)?.fill(true);
        let count = active.iter().filter(|&&marked| marked).count();
        *trace.marked.get_mut(index).ok_or(Failure::Script)? = count;
        if stop.is_some() {
            return Err(Failure::Source);
        }
        total += count;
    }
    // A receipt contains only a public count, at most 3 * 32.
    trace.receipt = Some(total);
    trace.deliveries += 1;
    Ok(())
}

#[test]
fn invalid_script_stops_before_request() {
    let mut trace = Trace::default();
    for (requests, failure) in [
        (&[24; 3][..], Some((3, 0))),
        (&[24; 3], Some((1, 25))),
        (&[24; 4], None),
        (&[16, 0], None),
        (&[16, 33], None),
    ] {
        assert_eq!(
            simulate(requests, failure, &mut trace),
            Err(Failure::Script)
        );
        assert_eq!(trace, Trace::default());
    }
}

#[test]
fn complete_requests_deliver_once() {
    // Distinct request shapes from T02. No simulated output contains bytes.
    let cases: &[(&[usize], [usize; 3], usize)] = &[
        (&[], [0, 0, 0], 0),
        (&[16], [16, 0, 0], 16),
        (&[24], [24, 0, 0], 24),
        (&[32], [32, 0, 0], 32),
        (&[32, 32], [32, 32, 0], 64),
        (&[16, 16, 16], [16, 16, 16], 48),
        (&[24, 24, 24], [24, 24, 24], 72),
        (&[32, 32, 32], [32, 32, 32], 96),
    ];
    for &(requests, expected, total) in cases {
        let mut trace = Trace::default();
        assert_eq!(simulate(requests, None, &mut trace), Ok(()));
        assert_eq!(trace.requested, expected);
        assert_eq!(trace.marked, expected);
        assert_eq!(trace.deliveries, 1);
        assert_eq!(trace.receipt, Some(total));
    }
}

fn check_failure(
    requests: &[usize],
    failure: (usize, usize),
    requested: [usize; 3],
    marked: [usize; 3],
) {
    let mut trace = Trace::default();
    assert_eq!(
        simulate(requests, Some(failure), &mut trace),
        Err(Failure::Source)
    );
    assert_eq!(trace.requested, requested);
    assert_eq!(trace.marked, marked);
    assert_eq!(trace.deliveries, 0);
    assert_eq!(trace.receipt, None);
}

#[test]
fn immediate_failure_delivers_nothing() {
    check_failure(&[24; 3], (0, 0), [24, 0, 0], [0; 3]);
    check_failure(&[32], (0, 0), [32, 0, 0], [0; 3]);
}

#[test]
fn partial_write_delivers_nothing() {
    check_failure(&[24; 3], (0, 12), [24, 0, 0], [12, 0, 0]);
    for written in 1..=32 {
        // Even a full write followed by an error must not be accepted.
        check_failure(&[32], (0, written), [32, 0, 0], [written, 0, 0]);
    }
}

#[test]
fn later_failure_discards_earlier_requests() {
    check_failure(&[32; 2], (1, 0), [32, 32, 0], [32, 0, 0]);
    check_failure(&[24; 3], (1, 7), [24, 24, 0], [24, 7, 0]);
    check_failure(&[16; 3], (2, 15), [16; 3], [16, 16, 15]);
    check_failure(&[32; 3], (2, 32), [32; 3], [32; 3]);
}
