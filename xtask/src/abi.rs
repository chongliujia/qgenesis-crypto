//! Chapter 026. Integer-only model of the proposed SHA3-256 C calling convention.

use crate::Result;
use std::io::{self, Write};

const SIZE: usize = 32;
const UNTOUCHED: u8 = 0xa5;
const WRITTEN: u8 = 0x5a;
type Shadow = [u8; SIZE + 2];

#[repr(i32)]
enum Status {
    Ok = 0,
    Length = 1,
    Null = 2,
    Range = 3,
}

// Zero represents NULL. Never convert these synthetic positions into pointers.
fn check(msg: usize, len: usize, out: usize, out_len: usize) -> Status {
    if out_len != SIZE || isize::try_from(len).is_err() {
        return Status::Length;
    }
    if out == 0 || (len != 0 && msg == 0) {
        return Status::Null;
    }
    let (Some(msg_end), Some(out_end)) = (msg.checked_add(len), out.checked_add(out_len)) else {
        return Status::Range;
    };
    // Two nonempty half-open intervals overlap exactly when both starts
    // precede the opposite end. An empty input owns no bytes at any position.
    if len != 0 && msg < out_end && out < msg_end {
        return Status::Range;
    }
    Status::Ok
}

// Keep the marked region separate from the address model, even on rejection.
fn simulate(args: [usize; 4], shadow: &mut Shadow) -> i32 {
    let [msg, len, out, out_len] = args;
    let status = check(msg, len, out, out_len);
    if matches!(status, Status::Ok) {
        shadow[1..=SIZE].fill(WRITTEN);
    }
    status as i32
}

pub(super) fn run() -> Result<()> {
    let mut output = io::stdout().lock();
    for (args, expected) in [
        ([100, 3, 103, 32], 0),
        ([100, 3, 102, 32], 3),
        ([100, 3, 68, 32], 0),
        ([100, 3, 69, 32], 3),
        ([0, 0, 103, 32], 0),
        ([0, 1, 103, 32], 2),
        ([0, 1, 103, 31], 1),
        ([100, 3, usize::MAX - 31, 32], 3),
    ] {
        let mut shadow = [UNTOUCHED; SIZE + 2];
        let status = simulate(args, &mut shadow);
        let marked = shadow.iter().filter(|&&b| b != UNTOUCHED).count();
        let expected_marks = if expected == 0 { SIZE } else { 0 };
        if status != expected
            || marked != expected_marks
            || shadow[0] != UNTOUCHED
            || shadow[SIZE + 1] != UNTOUCHED
        {
            return Err(format!("unexpected ABI model result for {args:?}").into());
        }
        let [msg, len, out, out_len] = args;
        writeln!(
            output,
            "model=abi-v1 msg={msg} msg_len={len} out={out} out_len={out_len} status={status} marked={marked}"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_precedence() {
        for out_len in [0, 31, 33, usize::MAX] {
            assert_eq!(check(100, 3, 103, out_len) as i32, 1);
            assert_eq!(check(0, 1, 0, out_len) as i32, 1);
        }
        assert_eq!(check(0, usize::MAX, 0, 32) as i32, 1);
        assert_eq!(check(0, 1, usize::MAX, 32) as i32, 2);
        assert_eq!(check(usize::MAX, 1, 0, 32) as i32, 2);
        assert_eq!(check(0, 0, 0, 32) as i32, 2);
        assert_eq!(check(0, 0, 1, 32) as i32, 0);
        assert_eq!(check(10, 0, 1, 32) as i32, 0);
    }

    #[test]
    fn address_limits() {
        let max = usize::MAX;
        let limit = isize::MAX.cast_unsigned();
        assert_eq!(check(33, limit, 1, 32) as i32, 0);
        assert_eq!(check(33, limit + 1, 1, 32) as i32, 1);
        assert_eq!(check(max - 1, 1, 1, 32) as i32, 0);
        assert_eq!(check(max, 1, 1, 32) as i32, 3);
        assert_eq!(check(0, 0, max - 32, 32) as i32, 0);
        assert_eq!(check(0, 0, max - 31, 32) as i32, 3);
    }

    #[test]
    fn overlap_matches_byte_ownership() {
        for len in [0, 1, 3, 31, 32, 33, 65] {
            for msg in 1..=72 {
                for out in 1..=72 {
                    // Enumerate bytes in the read set instead of comparing endpoints.
                    let shared = (msg..msg + len).any(|i| (out..out + 32).contains(&i));
                    let expected = if shared { 3 } else { 0 };
                    assert_eq!(
                        check(msg, len, out, 32) as i32,
                        expected,
                        "{msg} {len} {out}"
                    );
                }
            }
        }
    }

    #[test]
    fn guarded_writes() {
        for (args, expected) in [
            ([0, 0, 1, 32], 0),
            ([100, 3, 103, 32], 0),
            ([100, 3, 103, 31], 1),
            ([100, 3, 103, 33], 1),
            ([100, usize::MAX, 103, 32], 1),
            ([0, 1, 103, 32], 2),
            ([100, 3, 0, 32], 2),
            ([100, 3, 102, 32], 3),
            ([100, 32, 100, 32], 3),
            ([usize::MAX, 1, 1, 32], 3),
            ([100, 3, usize::MAX, 32], 3),
        ] {
            let mut shadow = [0xa5; 34];
            assert_eq!(simulate(args, &mut shadow), expected);
            for (i, byte) in shadow.into_iter().enumerate() {
                let modified = expected == 0 && i != 0 && i != 33;
                assert_eq!(byte, if modified { 0x5a } else { 0xa5 }, "{args:?} at {i}");
            }
        }
    }
}
