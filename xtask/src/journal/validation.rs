//! H109. Each call runs a new verifier. Check the complete on-disk bytes
//! against the independent H107.3 selectors, registration and public frames.

use super::{
    Action::{self, A, B, Init, Status},
    Last::{self, Empty},
    Report::{Applied, Current, Rejected, Retry},
    execute, read_limit,
};
use crate::{Result, decode_hex, history_vectors::Corpus, scratch::Scratch, transfer_stream};
use std::{
    fs::{self, File},
    path::Path,
    process::Stdio,
};

fn record(head: &[u8; 38], frames: &[u8]) -> Result<Vec<u8>> {
    let checkpoint = decode_hex::<95>(
        "51475631060900000000000000070000000000000004000000000000000a000000000000001e\
         bf56604e0b7beb4a69660982f458dcc0820de8b0f66546296b258bbb7e3b435d\
         6e6f64652d415147582f54582f763100000000000000000e00",
    )?;
    Ok([head.split_at(6).0, &checkpoint, frames].concat())
}

fn compare(path: &Path, expected: &[u8]) -> Result<()> {
    if !path.symlink_metadata()?.is_file()
        || read_limit(File::open(path)?, u16::try_from(expected.len())?)? != expected
    {
        return Err("unexpected ledger file contents".into());
    }
    Ok(())
}

// A rollback may leave a perfectly formed newer data file on disk.
// The selector and the set of retained records are separate expectations.
fn layout(
    dir: &Path,
    head: Option<&[u8]>,
    retained: Last,
    first: &[u8],
    both: &[u8],
) -> Result<()> {
    let trusted = dir.join("trusted");
    let records = usize::from(retained >= Last::A) + usize::from(retained == Last::B);
    let entries = |path: &Path| {
        fs::read_dir(path)?
            .take(5)
            .try_fold(0, |n, entry| entry.map(|_| n + 1))
    };
    if !trusted.symlink_metadata()?.is_dir()
        || entries(dir)? != 2 + records
        || entries(&trusted)? != 1 + usize::from(head.is_some())
    {
        return Err("unexpected ledger directory contents".into());
    }
    compare(&dir.join("format"), b"QGenesis test ledger v1\n")?;
    compare(&trusted.join("lock"), b"H108")?;
    if let Some(bytes) = head {
        compare(&trusted.join("head"), bytes)?;
    }
    if retained >= Last::A {
        compare(&dir.join("batch-a"), first)?;
    }
    if retained == Last::B {
        compare(&dir.join("batch-b"), both)?;
    }
    Ok(())
}

pub(crate) fn check(file: &Path) -> Result<()> {
    let zero = decode_hex::<38>(
        "5147423100ffe21625dd5201e7c964e916370da2b4cfce4da9cbdbfdc58f95bfc3009dace5df",
    )?;
    let one = decode_hex::<38>(
        "5147423101fe66e375cc0bfbcc87661b8b45994acc44693688f99259a64b2ae879f14e093c5a",
    )?;
    let two = decode_hex::<38>(
        "5147423102fd90a50313240c3a34ef41c11c4fa17da4d2c99b2d9d0edb12b27a2c26aeb4eac9",
    )?;
    let mut bytes = Vec::with_capacity(17_135);
    transfer_stream::send(&Corpus::load()?, &mut bytes)?;
    let full: &[u8; 17_135] = bytes.as_slice().try_into()?;
    let (a, b) = full.split_at(6854);
    let first = record(&one, a)?;
    let both = record(&two, full)?;

    let scratch = Scratch::new()?;
    let dir = scratch.path().join("ledger");
    let sample = scratch.path().join("input");
    let run =
        |op: Action, floor, data: &[u8], expected, head: Option<&[u8]>, retained| -> Result<()> {
            let input = if op.payment().is_some() {
                fs::write(&sample, data)?;
                File::open(&sample)?.into()
            } else {
                Stdio::null()
            };
            let actual = execute(file, &dir, op, floor, input)?;
            if actual != expected {
                return Err(format!("journal {op:?} expected {expected:?}, got {actual:?}").into());
            }
            layout(&dir, head, retained, &first, &both)
        };

    run(Init, Empty, &[], Current(Empty), Some(&zero), Empty)?;
    run(Status, Empty, &[], Current(Empty), Some(&zero), Empty)?;
    run(B, Empty, b, Rejected("batch order"), Some(&zero), Empty)?;
    run(A, Empty, a, Applied, Some(&one), Last::A)?;
    run(A, Last::A, a, Retry, Some(&one), Last::A)?;
    for wrong in [b.split_at(10_280).0, &[b, &[0]].concat()] {
        run(B, Last::A, wrong, Rejected("length"), Some(&one), Last::A)?;
    }
    let mut bad = b.to_vec();
    *bad.last_mut().ok_or("missing signature")? ^= 1;
    run(B, Last::A, &bad, Rejected("signature"), Some(&one), Last::A)?;
    run(B, Last::A, b, Applied, Some(&two), Last::B)?;
    if execute(file, &dir, Init, Empty, Stdio::null()).is_ok() {
        return Err("journal reset an existing ledger".into());
    }
    run(Status, Last::B, &[], Current(Last::B), Some(&two), Last::B)?;
    for floor in [Empty, Last::B] {
        run(B, floor, b, Retry, Some(&two), Last::B)?;
    }
    run(A, Last::A, a, Rejected("batch order"), Some(&two), Last::B)?;

    let selector = dir.join("trusted/head");
    fs::write(&selector, one)?;
    run(Status, Last::A, &[], Current(Last::A), Some(&one), Last::B)?;
    for (op, data) in [(Status, &[][..]), (A, a), (B, b)] {
        run(op, Last::B, data, Rejected("rollback"), Some(&one), Last::B)?;
    }
    let short = two.split_at(37).0;
    fs::write(&selector, short)?;
    run(
        Status,
        Empty,
        &[],
        Rejected("corrupt"),
        Some(short),
        Last::B,
    )?;
    fs::remove_file(&selector)?;
    run(B, Empty, b, Rejected("corrupt"), None, Last::B)?;
    eprintln!(
        "Rust journal checks passed: both batches restored, retries unchanged, rollback and corrupt selectors rejected"
    );
    Ok(())
}
