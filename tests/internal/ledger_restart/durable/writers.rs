//! H99. The winner can commit, exit, or die with its staged record intact.

use super::{
    super::{
        CONFIRMED, FRESH, HISTORY, Head, PREFIX, RETRY, REVOKED, Revoked, SEAL, TOTAL, Three, Two,
        decode_hex, fs, io, read, unexpected,
    },
    BAD_HEAD, HEAD_SIZE, INVALID_SIGNATURE,
    Op::{InvalidPay, Pay, Probe, Revoke},
    SELECTED, STALE, Site,
    Stage::{BeforeCommit, Committed, Contended},
    check_record,
};
use crate::sha3::sha3_256;

// H94.4, H99.3. Independently assembled public histories hashed with OpenSSL.
const TWO_PAYMENTS: &str = "76e69c99e0567af3a39bc144e2cfbb455078dbbcef457e3ca26b66f217c03ba0";
const THREE_PAYMENTS: &str = "d19499867ccf821a7634002d4f62d8e1173730c3caebed97c1fd967295f6ebbd";

fn check(site: &Site, expected: Head) -> io::Result<()> {
    let code = match expected {
        Two => FRESH,
        Three => RETRY,
        Revoked => REVOKED,
    };
    site.run(Probe, code)?;
    check_record(site.dir(), expected)?;
    for (head, size, digest) in [
        (Two, PREFIX, TWO_PAYMENTS),
        (Three, TOTAL, THREE_PAYMENTS),
        (Revoked, TOTAL, THREE_PAYMENTS),
    ] {
        let [archive, live] = head.paths(site.dir());
        let history = read(&archive, size).map_err(unexpected)?;
        assert_eq!(sha3_256(&history), decode_hex(digest).map_err(unexpected)?);
        let snapshot = read(&live, 127).map_err(unexpected)?;
        assert_eq!(sha3_256(&snapshot), head.seal()?);
        if head == expected {
            break;
        }
    }
    Ok(())
}

enum Exit {
    Normal,
    Before,
    After,
}

fn interleavings() -> io::Result<()> {
    // The table specifies (result, committed row) for a committed first
    // operation, then for an interrupted and uncommitted first operation.
    for (first, second, committed, interrupted) in [
        (Pay, Pay, (RETRY, Three), (CONFIRMED, Three)),
        (Pay, Revoke, (CONFIRMED, Revoked), (STALE, Two)),
        (Revoke, Pay, (REVOKED, Revoked), (RETRY, Three)),
    ] {
        for exit in [Exit::Normal, Exit::Before, Exit::After] {
            let site = Site::new()?;
            if matches!(first, Revoke) {
                site.run(Pay, CONFIRMED)?;
            }
            let stage = if matches!(exit, Exit::After) {
                Committed
            } else {
                BeforeCommit
            };
            let holder = site.park(first, stage)?;
            let mut waiting = site.park(second, Contended)?;
            waiting.release()?;
            let (result, row) = match exit {
                Exit::Normal => {
                    holder.resume(CONFIRMED)?;
                    committed
                }
                Exit::Before => {
                    holder.kill()?;
                    interrupted
                }
                Exit::After => {
                    holder.kill()?;
                    committed
                }
            };
            waiting.finish(result)?;
            check(&site, row)?;
        }
    }
    Ok(())
}

fn simultaneous_retries() -> io::Result<()> {
    for (first, valid, invalid, row) in [
        (Pay, RETRY, INVALID_SIGNATURE, Three),
        (Revoke, REVOKED, REVOKED, Revoked),
    ] {
        let site = Site::new()?;
        if matches!(first, Revoke) {
            site.run(Pay, CONFIRMED)?;
        }
        let holder = site.park(first, BeforeCommit)?;
        // Each child must have hit WouldBlock before the next is launched.
        // Release all three before the holder commits, in no assumed lock order.
        let mut one = site.park(Pay, Contended)?;
        let mut two = site.park(Pay, Contended)?;
        let mut altered = site.park(InvalidPay, Contended)?;
        one.release()?;
        two.release()?;
        altered.release()?;
        holder.resume(CONFIRMED)?;
        one.finish(valid)?;
        two.finish(valid)?;
        altered.finish(invalid)?;
        check(&site, row)?;
    }
    Ok(())
}

fn damaged_winner() -> io::Result<()> {
    for code in [BAD_HEAD, HISTORY, SEAL] {
        let site = Site::new()?;
        site.run(Pay, CONFIRMED)?;
        let holder = site.park(Revoke, Committed)?;
        let waiting = site.park(Pay, Contended)?;
        holder.kill()?;

        // No child is accessing the files here. The waiting writer is still
        // parked at the contention marker, with a valid older pair on disk.
        let head = site.dir().join(SELECTED);
        let [history, live] = Revoked.paths(site.dir());
        let mut images = [
            (BAD_HEAD, &head, read(&head, HEAD_SIZE).map_err(unexpected)?),
            (
                HISTORY,
                &history,
                read(&history, TOTAL).map_err(unexpected)?,
            ),
            (SEAL, &live, read(&live, 127).map_err(unexpected)?),
        ];
        for (refusal, file, data) in &mut images {
            if *refusal == code {
                *data
                    .last_mut()
                    .ok_or_else(|| io::Error::other("empty image"))? ^= 1;
                fs::write(*file, data)?;
            }
        }
        waiting.resume(code)?;
        site.run(Probe, code)?;
        for (_, file, original) in images {
            assert_eq!(read(file, original.len()).map_err(unexpected)?, original);
        }
    }
    Ok(())
}

#[test]
fn contenders_reload_committed_pair() -> io::Result<()> {
    interleavings()?;
    simultaneous_retries()?;
    damaged_winner()
}
