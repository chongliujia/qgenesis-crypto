//! I82. Hand-counted I/O scripts, including drivers that break the trait contract.

extern crate std;

use super::document_io::{Budget, Failure, pump};
use std::{
    io::{self, ErrorKind as Kind, Read, Write},
    vec::Vec,
};

#[derive(Default)]
struct Source<'a> {
    bytes: &'a [u8],
    interrupted: u32,
    fail_at_end: Option<Kind>,
    calls: u32,
}

impl Read for Source<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupted != 0 {
            self.interrupted -= 1;
            return Err(Kind::Interrupted.into());
        }
        if let (true, Some(kind)) = (self.bytes.is_empty(), self.fail_at_end) {
            return Err(kind.into());
        }
        let n = out.len().min(3);
        self.bytes.read(out.get_mut(..n).ok_or(Kind::InvalidData)?)
    }
}

#[derive(Default)]
struct Dest {
    bytes: Vec<u8>,
    writes: u32,
    flushes: u32,
    reject_write: Option<Kind>,
    reject_flush: Option<Kind>,
}

impl Write for Dest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if let Some(kind) = self.reject_write.take() {
            return Err(kind.into());
        }
        let n = bytes.len().min(2);
        self.bytes.write(bytes.get(..n).ok_or(Kind::InvalidData)?)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if let Some(kind) = self.reject_flush.take() {
            return Err(kind.into());
        }
        Ok(())
    }
}

fn kind<T>(result: Result<(), Failure<T>>) -> Option<Kind> {
    match result {
        Err(Failure::Io(e)) => Some(e.kind()),
        _ => None,
    }
}

#[test]
fn short_operations_and_interrupts() {
    // Reads: two interrupts, 3 + 3 + 1 + EOF. Writes: one interrupt,
    // 2 + 1 + 2 + 1 + 1. Flush: one interrupt followed by success.
    for limit in 0..=14 {
        let mut src = Source {
            bytes: b"1234567",
            interrupted: 2,
            ..Source::default()
        };
        let mut dst = Dest {
            reject_write: Some(Kind::Interrupted),
            reject_flush: Some(Kind::Interrupted),
            ..Dest::default()
        };
        let mut seen = Vec::new();
        let mut lengths = Vec::new();
        let result = pump(&mut src, &mut dst, 7, &mut Budget::new(limit), |chunk| {
            seen.extend_from_slice(chunk);
            lengths.push(chunk.len());
            Ok::<(), ()>(())
        });
        assert_eq!(u64::from(src.calls + dst.writes + dst.flushes), limit);
        assert!(b"1234567".starts_with(&seen));
        assert!(seen.starts_with(&dst.bytes));
        if limit == 14 {
            assert!(result.is_ok());
            assert_eq!(lengths, [3, 3, 1]);
            assert_eq!(dst.bytes, b"1234567");
            assert_eq!((src.calls, dst.writes, dst.flushes), (6, 6, 2));
        } else {
            assert!(matches!(result, Err(Failure::Exhausted)));
        }
    }
}

#[test]
fn bounded_eof_and_zero_length() {
    let mut dst = Dest::default();
    let mut seen = 0;
    let mut observe = |bytes: &[u8]| {
        seen += bytes.len();
        Ok::<(), ()>(())
    };
    let mut input = b"suffix".as_slice();
    assert!(matches!(
        pump(&mut input, &mut dst, 0, &mut Budget::new(2), &mut observe),
        Err(Failure::Trailing)
    ));
    assert_eq!(input, b"uffix");
    assert_eq!(dst.flushes, 0);
    assert!(
        pump(
            &mut io::empty(),
            &mut dst,
            0,
            &mut Budget::new(2),
            &mut observe
        )
        .is_ok()
    );
    assert_eq!(dst.flushes, 1);
    let mut extra = b"data!next".as_slice();
    assert!(matches!(
        pump(&mut extra, &mut dst, 4, &mut Budget::new(6), &mut observe),
        Err(Failure::Trailing)
    ));
    assert_eq!(extra, b"next");
    assert_eq!(seen, 4);
    assert_eq!(dst.bytes, b"data");
    assert_eq!(dst.flushes, 1);
    let short = pump(
        &mut b"x".as_slice(),
        &mut dst,
        u64::MAX,
        &mut Budget::new(3),
        |_| Ok::<(), ()>(()),
    );
    assert_eq!(kind(short), Some(Kind::UnexpectedEof));
    assert_eq!(dst.flushes, 1);
}

#[test]
fn errors_do_not_publish() {
    let mut src = Source {
        bytes: b"oneTWO",
        ..Source::default()
    };
    let mut dst = Dest::default();
    let result = pump(&mut src, &mut dst, 6, &mut Budget::new(10), |bytes| {
        if bytes == b"one" { Ok(()) } else { Err(17) }
    });
    assert!(matches!(result, Err(Failure::Consumer(17))));
    assert_eq!(dst.bytes, b"one");
    assert_eq!(dst.flushes, 0);
    for failure in [Kind::PermissionDenied, Kind::TimedOut, Kind::WouldBlock] {
        let mut src = Source {
            bytes: b"x",
            fail_at_end: Some(failure),
            ..Source::default()
        };
        let result = pump(&mut src, &mut dst, 1, &mut Budget::new(3), |_| {
            Ok::<(), ()>(())
        });
        assert_eq!(kind(result), Some(failure));
        assert_eq!(dst.flushes, 0);
        for writing in [true, false] {
            let mut output = Dest {
                reject_write: writing.then_some(failure),
                reject_flush: (!writing).then_some(failure),
                ..Dest::default()
            };
            let result = pump(
                &mut b"x".as_slice(),
                &mut output,
                1,
                &mut Budget::new(4),
                |_| Ok::<(), ()>(()),
            );
            assert_eq!(kind(result), Some(failure));
            assert_eq!(output.flushes, u32::from(!writing));
        }
    }
}

struct Misreport;

impl Read for Misreport {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(usize::MAX)
    }
}
impl Write for Misreport {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Ok(usize::MAX)
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(Kind::Other.into())
    }
}

#[test]
fn invalid_counts_and_no_progress() {
    let consume = |_: &[u8]| Ok::<(), ()>(());
    for size in [0, 1, 4093, u64::MAX] {
        let result = pump(
            &mut Misreport,
            &mut io::sink(),
            size,
            &mut Budget::new(3),
            consume,
        );
        assert_eq!(kind(result), Some(Kind::InvalidData));
    }
    let bad = pump(
        &mut b"a".as_slice(),
        &mut Misreport,
        1,
        &mut Budget::new(2),
        consume,
    );
    assert_eq!(kind(bad), Some(Kind::InvalidData));
    let zero = pump(
        &mut b"a".as_slice(),
        &mut [0u8; 0].as_mut_slice(),
        1,
        &mut Budget::new(2),
        consume,
    );
    assert_eq!(kind(zero), Some(Kind::WriteZero));
    let mut source = Source {
        interrupted: u32::MAX,
        ..Source::default()
    };
    for size in [0, u64::MAX] {
        assert!(matches!(
            pump(
                &mut source,
                &mut io::sink(),
                size,
                &mut Budget::new(11),
                consume
            ),
            Err(Failure::Exhausted)
        ));
    }
    assert_eq!(source.calls, 22);
}

#[test]
fn every_small_length_and_split() -> Result<(), &'static str> {
    const DATA: &[u8] = b"ABCDEFGH";
    for end in 0..=DATA.len() {
        let (bytes, _) = DATA.split_at(end);
        for split in 0..=end {
            let (lo, hi) = bytes.split_at(split);
            for declared in 0..=9_usize {
                let mut dest = Vec::new();
                let mut seen = Vec::new();
                let mut input = lo.chain(hi);
                let length = u64::try_from(declared).map_err(|_| "fixture size")?;
                let result = pump(&mut input, &mut dest, length, &mut Budget::new(6), |s| {
                    seen.extend_from_slice(s);
                    Ok::<(), ()>(())
                });
                let expected = bytes.split_at(end.min(declared)).0;
                assert_eq!(dest, expected);
                assert_eq!(seen, expected);
                match end.cmp(&declared) {
                    core::cmp::Ordering::Equal => assert!(result.is_ok()),
                    core::cmp::Ordering::Less => {
                        assert_eq!(kind(result), Some(Kind::UnexpectedEof))
                    }
                    core::cmp::Ordering::Greater => {
                        assert!(matches!(result, Err(Failure::Trailing)))
                    }
                }
            }
        }
    }
    Ok(())
}
