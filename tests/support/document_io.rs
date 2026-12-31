//! I82. Bounded host I/O on a single finite stream of public bytes.
//! When receiving, keep the destination private through verification and readback.

extern crate std;

use std::io::{self, ErrorKind, Read, Write};

const BLOCK: u16 = 4093;

#[derive(Debug)]
pub(crate) enum Failure<E> {
    Io(io::Error),
    Consumer(E),
    Exhausted,
    Trailing,
}

impl<E: core::fmt::Debug> core::fmt::Display for Failure<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "file I/O: {error}"),
            Self::Consumer(error) => write!(f, "consumer: {error:?}"),
            Self::Exhausted => f.write_str("I/O call limit reached"),
            Self::Trailing => f.write_str("trailing byte"),
        }
    }
}

pub(crate) struct Budget(u64);

impl Budget {
    pub(crate) fn new(calls: u64) -> Self {
        Self(calls)
    }

    fn attempt<T, E>(
        &mut self,
        mut operation: impl FnMut() -> io::Result<T>,
    ) -> Result<T, Failure<E>> {
        loop {
            self.0 = self.0.checked_sub(1).ok_or(Failure::Exhausted)?;
            match operation() {
                Ok(value) => return Ok(value),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(Failure::Io(error)),
            }
        }
    }
}

fn invalid<E>() -> Failure<E> {
    Failure::Io(ErrorKind::InvalidData.into())
}

fn store<E>(
    dest: &mut impl Write,
    mut bytes: &[u8],
    budget: &mut Budget,
) -> Result<(), Failure<E>> {
    while !bytes.is_empty() {
        let written = budget.attempt(|| dest.write(bytes))?;
        if written == 0 {
            return Err(Failure::Io(ErrorKind::WriteZero.into()));
        }
        bytes = bytes.get(written..).ok_or_else(invalid)?;
    }
    Ok(())
}

/// Always discard both the consumer and the unpublished destination on error.
/// The caller supplies a finite source and a trusted byte bound.
pub(crate) fn pump<E>(
    source: &mut impl Read,
    dest: &mut impl Write,
    declared: u64,
    budget: &mut Budget,
    mut consume: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), Failure<E>> {
    let mut buffer = [0; BLOCK as usize];
    let mut left = declared;
    while left != 0 {
        // Bound before narrowing, including on 32-bit hosts.
        let want = usize::try_from(left.min(u64::from(BLOCK))).map_err(|_| invalid())?;
        let room = buffer.get_mut(..want).ok_or_else(invalid)?;
        let n = budget.attempt(|| source.read(room))?;
        if n == 0 {
            return Err(Failure::Io(ErrorKind::UnexpectedEof.into()));
        }
        let part = room.get(..n).ok_or_else(invalid)?;
        consume(part).map_err(Failure::Consumer)?;
        store(dest, part, budget)?;
        // n <= want <= left, even when declared is u64::MAX.
        left -= u64::try_from(n).map_err(|_| invalid())?;
    }
    match budget.attempt(|| source.read(&mut [0]))? {
        0 => budget.attempt(|| dest.flush()),
        1 => Err(Failure::Trailing),
        _ => Err(invalid()),
    }
}
