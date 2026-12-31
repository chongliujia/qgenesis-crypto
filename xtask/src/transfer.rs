//! A fixed unsigned stream replay and an independent signed recovery test driver.

use crate::{Result, interop, policy};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;

use crate::ledger::{Body, Reject, apply, fields};

pub(super) fn fixture() -> Body {
    let mut body = [0; 114];
    body[..2].copy_from_slice(&[1, 0]);
    body[2..34].fill(0x11);
    body[34..66].fill(0x22);
    body[66..98].fill(0x33);
    body[98..106].copy_from_slice(&1250_u64.to_le_bytes());
    body[106..].copy_from_slice(&7_u64.to_le_bytes());
    body
}

fn replay(mut input: impl Read, mut output: impl Write) -> Result<()> {
    let mut bodies = [[0; 114]; 2];
    input.read_exact(bodies.as_flattened_mut())?;
    if input.read(&mut [0])? != 0 {
        return Err("trailing data after the second transaction".into());
    }
    let expected = fixture();
    if bodies.iter().any(|body| body != &expected) {
        return Err("both transactions must match the fixed public sample".into());
    }

    let mut state = [2000, 300, 7];
    if apply(&mut state, fields(&bodies[0])?).is_err() || state != [750, 1550, 8] {
        return Err("unexpected first transfer result".into());
    }
    // Only these two identical bodies make a sequence mismatch a duplicate.
    let committed = state;
    if apply(&mut state, fields(&bodies[1])?) != Err(Reject::Sequence) || state != committed {
        return Err("duplicate was not rejected with unchanged balances and sequence".into());
    }
    writeln!(
        output,
        "first=committed state={committed:?} second=duplicate state={state:?}"
    )?;
    output.flush()?;
    Ok(())
}

const RECOVERY: [&str; 20] = [
    "tests::verified_transfer::recovery::journal_rejects_damage",
    "tests::verified_transfer::recovery::rejection_preserves_clock_and_receipt",
    "tests::verified_transfer::recovery::process::restart_and_serialized_writers",
    "tests::ledger_restart::pair_commit_and_restart",
    "tests::ledger_restart::durable::coordinator_exit_and_retry",
    "tests::ledger_restart::durable::invalid_selection_never_falls_back",
    "tests::ledger_restart::durable::writers::contenders_reload_committed_pair",
    "tests::transfer_history_cases::session::journal::restore_and_retry",
    "tests::transfer_history_cases::session::journal::corrupt_record",
    "tests::transfer_history_cases::session::journal::batch_failures",
    "tests::transfer_history_cases::session::durable::persisted_pipe",
    "tests::transfer_history_cases::session::durable::harness::worker_replies",
    "tests::transfer_history_cases::session::durable::cases::crash_and_retry",
    "tests::transfer_history_cases::session::durable::cases::rejected_batches_preserve_history",
    "tests::transfer_history_cases::session::durable::cases::corruption_no_fallback",
    "tests::transfer_history_cases::session::durable::cases::contenders_reload",
    "tests::transfer_history_cases::session::durable::store::persistent_command",
    "tests::transfer_history_cases::session::durable::store::minimum_checkpoint",
    "tests::transfer_history_cases::session::durable::store::store_layout",
    "tests::transfer_history_cases::session::durable::store::exact_batch",
];

const SINGLE: &str = "tests::verified_transfer::recovery::";

fn check_recovery(cases: &[&str]) -> Result<()> {
    use std::collections::BTreeSet;
    let required = crate::inventory::CORE
        .iter()
        .copied()
        .filter(|name| {
            name.starts_with(SINGLE)
                || name.starts_with("tests::ledger_restart::")
                || name.starts_with("tests::transfer_history_cases::session::journal::")
                || name.starts_with("tests::transfer_history_cases::session::durable::")
        })
        .collect::<BTreeSet<_>>();
    if cases.len() != required.len() || cases.iter().copied().collect::<BTreeSet<_>>() != required {
        return Err("recovery cases differ from required tests".into());
    }
    Ok(())
}

fn recover() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    check_recovery(&RECOVERY)?;
    for name in RECOVERY {
        interop::exact_test(name)?;
        let case = name.strip_prefix(SINGLE).unwrap_or(name);
        writeln!(
            io::stdout().lock(),
            "signed transfer recovery: {case} passed"
        )?;
    }
    Ok(())
}

pub(super) fn run(mode: &str) -> Result<()> {
    match mode {
        "emit" if io::stdout().is_terminal() => {
            Err("redirect binary stdout to a pipe or file".into())
        }
        "emit" => {
            let mut out = io::stdout().lock();
            out.write_all(&fixture())?;
            out.flush()?;
            Ok(())
        }
        "replay" => replay(io::stdin().lock(), io::stdout().lock()),
        "recover" => recover(),
        "receipts" => crate::signature_interop::receipts::run(),
        "send" | "receive" | "corpus" => crate::transfer_stream::run(mode),
        _ => Err(
            "usage: cargo xtask transfer <emit|replay|recover|receipts|send|receive|corpus>".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_recovery_cases_are_required() -> Result<()> {
        check_recovery(&RECOVERY)?;
        assert!(check_recovery(&RECOVERY[..6]).is_err());
        for index in 0..RECOVERY.len() {
            let mut missing = RECOVERY.to_vec();
            missing.remove(index);
            assert!(check_recovery(&missing).is_err());
        }
        let mut cases = RECOVERY.to_vec();
        cases.push(RECOVERY[0]);
        assert!(check_recovery(&cases).is_err());
        for wrong in [
            RECOVERY[0],
            "tests::ledger_restart::typo",
            "tests::transfer_history_cases::session::durable::typo",
        ] {
            let mut cases = RECOVERY;
            cases[6] = wrong;
            assert!(check_recovery(&cases).is_err());
        }
        Ok(())
    }

    // F01, hand-written independently of fixture() and its endian conversions.
    const FROZEN: &Body = b"\x01\x00\
        \x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\
        \x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\
        \x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\
        \x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\
        \x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\
        \x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\
        \xe2\x04\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00";

    #[test]
    fn frozen_transfer_bytes() -> Result<()> {
        assert_eq!(&fixture(), FROZEN);
        assert_eq!(fields(FROZEN)?, (1250, 7));
        Ok(())
    }

    #[test]
    fn commit_once_then_duplicate() -> Result<()> {
        let mut out = Vec::new();
        let (head, tail) = FROZEN.split_at(101);
        replay(head.chain(tail).chain(FROZEN.as_slice()), &mut out)?;
        assert_eq!(
            out,
            b"first=committed state=[750, 1550, 8] second=duplicate state=[750, 1550, 8]\n"
        );
        let mut state = [2000, 300, 7];
        assert_eq!(apply(&mut state, (1250, 7)), Ok(()));
        assert_eq!(state, [750, 1550, 8]);
        assert_eq!(apply(&mut state, (1250, 7)), Err(Reject::Sequence));
        assert_eq!(state, [750, 1550, 8]);
        Ok(())
    }

    #[test]
    fn rejects_wrong_stream() -> Result<()> {
        let mut data = FROZEN.repeat(2);
        let mut out = Vec::new();
        for i in 0..data.len() {
            assert!(replay(data.get(..i).ok_or("bad length")?, &mut out).is_err());
            let mut altered = data.clone();
            *altered.get_mut(i).ok_or("bad position")? ^= 1;
            assert!(replay(altered.as_slice(), &mut out).is_err());
        }
        assert!(replay(&[0_u8; 228][..], &mut out).is_err());
        assert!(replay(data.as_slice(), &mut [0_u8; 3][..]).is_err());
        data.push(0);
        assert!(replay(data.as_slice(), &mut out).is_err());
        assert!(out.is_empty());
        assert!(run("unknown").is_err());
        Ok(())
    }

    #[test]
    fn rejected_updates_preserve_state() {
        for (mut state, transfer, reason) in [
            ([2000, 300, 7], (1250, 6), Reject::Sequence),
            ([2000, 300, 7], (1250, 8), Reject::Sequence),
            ([2000, 300, 7], (0, 7), Reject::Zero),
            ([2000, 300, 7], (2001, 7), Reject::Funds),
            (
                [2000, u64::MAX - 1249, 7],
                (1250, 7),
                Reject::CreditOverflow,
            ),
            (
                [2000, 300, u64::MAX],
                (1250, u64::MAX),
                Reject::SequenceOverflow,
            ),
        ] {
            let before = state;
            assert_eq!(apply(&mut state, transfer), Err(reason));
            assert_eq!(state, before);
        }
    }
}
