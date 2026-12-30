//! Two deliveries of one public fixture. No signature checking or account authorization.

use crate::Result;
use std::io::{self, IsTerminal, Read, Write};

type Body = [u8; 114];

fn fixture() -> Body {
    let mut body = [0; 114];
    body[..2].copy_from_slice(&[1, 0]);
    body[2..34].fill(0x11);
    body[34..66].fill(0x22);
    body[66..98].fill(0x33);
    body[98..106].copy_from_slice(&1250_u64.to_le_bytes());
    body[106..].copy_from_slice(&7_u64.to_le_bytes());
    body
}

fn fields(body: &Body) -> Result<(u64, u64)> {
    let amount = u64::from_le_bytes(body[98..106].try_into()?);
    let sequence = u64::from_le_bytes(body[106..].try_into()?);
    Ok((amount, sequence))
}

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    Sequence,
    Zero,
    Funds,
    CreditOverflow,
    SequenceOverflow,
}

fn apply(state: &mut [u64; 3], (amount, sequence): (u64, u64)) -> std::result::Result<(), Reject> {
    let [sender, recipient, next] = *state;
    if sequence != next {
        return Err(Reject::Sequence);
    }
    if amount == 0 {
        return Err(Reject::Zero);
    }
    // No writes until all three candidate values are representable.
    let debit = sender.checked_sub(amount).ok_or(Reject::Funds)?;
    let credit = recipient
        .checked_add(amount)
        .ok_or(Reject::CreditOverflow)?;
    let following = next.checked_add(1).ok_or(Reject::SequenceOverflow)?;
    *state = [debit, credit, following];
    Ok(())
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
        _ => Err("usage: cargo xtask transfer <emit|replay>".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
