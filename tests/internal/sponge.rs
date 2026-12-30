//! Chapter 003, P01–P03. The permutation is opaque. Only public test data is used.

use super::decode_hex;
use crate::bitops::{BitIndex64, hamming};
use crate::math::mod_norm;

const RATE: usize = 136;
type Block = [u8; RATE];
type State = [u8; 200];
type Result<T> = core::result::Result<T, &'static str>;

#[derive(Clone, Copy)]
enum Domain {
    Sha3_256,
    Shake256,
}

// FIPS 202, Algorithms 8 and 9. Pack the bit string independently of the
// combined suffix bytes used in the article's tables.
fn final_block(tail: &[u8], domain: Domain) -> Result<Block> {
    if tail.len() >= RATE {
        return Err("full blocks must be consumed first");
    }
    let suffix: &[bool] = match domain {
        Domain::Sha3_256 => &[false, true],
        Domain::Shake256 => &[true; 4],
    };
    // At most 135 bytes and four suffix bits, so m <= 1084.
    let m = i64::try_from(tail.len() * 8 + suffix.len()).map_err(|_| "invalid bit length")?;
    let zeros = mod_norm(-m - 2, 1088).ok_or("invalid rate")?;
    let zeros = usize::try_from(zeros).map_err(|_| "invalid padding length")?;
    let mut bits = tail
        .iter()
        .flat_map(|&byte| (0..8).map(move |i| (byte >> i) & 1 != 0))
        .chain(suffix.iter().copied())
        .chain([true])
        .chain(core::iter::repeat_n(false, zeros))
        .chain([true]);

    let mut block = [0; RATE];
    for bytes in block.as_chunks_mut::<8>().0 {
        let mut lane = 0_u64;
        for i in 0..u64::BITS {
            if bits.next().ok_or("short block")? {
                lane |= BitIndex64::new(i).ok_or("invalid lane position")?.mask();
            }
        }
        *bytes = lane.to_le_bytes();
    }
    if bits.next().is_some() {
        return Err("long block");
    }
    Ok(block)
}

#[test]
fn padding_matches_published_bytes() -> Result<()> {
    let mut message = [0xa3; RATE];
    message
        .first_chunk_mut::<3>()
        .ok_or("missing prefix")?
        .copy_from_slice(b"abc");
    for len in 0..RATE {
        let tail = message.get(..len).ok_or("invalid tail")?;
        let sha3 = final_block(tail, Domain::Sha3_256)?;
        let shake = final_block(tail, Domain::Shake256)?;
        for (block, suffix, combined) in [(&sha3, 0x06, 0x86), (&shake, 0x1f, 0x9f)] {
            let (prefix, padding) = block.split_at(len);
            assert_eq!(prefix, tail);
            match padding {
                [last] => assert_eq!(*last, combined),
                [first, middle @ .., last] => {
                    assert_eq!((*first, *last), (suffix, 0x80));
                    assert!(middle.iter().all(|&byte| byte == 0));
                }
                [] => return Err("missing padding"),
            }
        }
        assert_eq!(hamming(&sha3, &shake), Some(3), "tail length {len}");
    }
    assert!(final_block(&message, Domain::Sha3_256).is_err());
    assert!(final_block(&[0; RATE + 1], Domain::Shake256).is_err());
    Ok(())
}

struct Schedule<'a> {
    whole: &'a [Block],
    last: Block,
    extra: usize,
}

fn shake_schedule(message: &[u8], output_len: usize) -> Result<Schedule<'_>> {
    let (whole, tail) = message.as_chunks::<RATE>();
    // Even a block-aligned message has a final padding block.
    let last = final_block(tail, Domain::Shake256)?;
    // The last absorption already supplies the first rate bytes of output.
    let extra = output_len.saturating_sub(1) / RATE;
    Ok(Schedule { whole, last, extra })
}

#[test]
fn published_block_counts() -> Result<()> {
    let message = [0xa3; RATE];
    for (n, expected) in [(0, 1), (134, 1), (135, 1), (136, 2)] {
        let input = message.get(..n).ok_or("invalid length")?;
        let plan = shake_schedule(input, 32)?;
        assert_eq!(plan.whole.len() + 1, expected);
        assert_eq!(plan.extra, 0);
    }
    for (len, extra) in [(0, 0), (136, 0), (137, 1), (272, 1), (273, 2)] {
        let plan = shake_schedule(b"abc", len)?;
        assert_eq!(plan.whole.len(), 0);
        assert_eq!(plan.extra, extra);
    }
    let plan = shake_schedule(&message, 137)?;
    assert_eq!(plan.whole, &[message]);
    assert_eq!(plan.last, final_block(&[], Domain::Shake256)?);
    assert_eq!(plan.whole.len() + 1 + plan.extra, 3);
    Ok(())
}

// Only accept the recorded transition when its entire input matches.
fn next_state(state: &State, record: &str) -> Result<State> {
    let (before, after) = record.split_once(' ').ok_or("missing state")?;
    if *state != decode_hex::<200>(before)? {
        return Err("state differs from NIST input");
    }
    decode_hex(after)
}

const TRACE: &str = include_str!("../vectors/shake256-1600.txt");

#[test]
fn nist_shake256_trace() -> Result<()> {
    let mut records = TRACE.lines();
    let expected = decode_hex::<512>(records.next_back().ok_or("missing output")?)?;
    let message = [0xa3; 200];
    let mut state = [0; 200];
    let plan = shake_schedule(&message, expected.len())?;
    for block in plan.whole.iter().chain([&plan.last]) {
        for (byte, &value) in state.iter_mut().zip(block) {
            *byte ^= value;
        }
        state = next_state(&state, records.next().ok_or("missing absorption")?)?;
    }

    // Byte 137 comes from the next state. The current capacity starts at d2.
    assert_eq!(state.get(RATE), Some(&0xd2));
    assert_eq!(expected.get(RATE), Some(&0x51));
    let mut output = expected.chunks(RATE);
    for i in 0..=plan.extra {
        if i > 0 {
            state = next_state(&state, records.next().ok_or("missing squeeze")?)?;
        }
        let chunk = output.next().ok_or("extra squeeze")?;
        assert_eq!(state.get(..chunk.len()), Some(chunk), "output block {i}");
    }
    assert!(records.next().is_none());
    assert!(output.next().is_none());
    Ok(())
}

#[test]
fn trace_rejects_incorrect_inputs() -> Result<()> {
    let first = TRACE.lines().next().ok_or("missing transition")?;
    let mut state = [0; 200];
    state.get_mut(..RATE).ok_or("missing rate")?.fill(0xa3);
    assert!(next_state(&state, first).is_ok());
    *state.last_mut().ok_or("missing capacity")? ^= 1;
    assert!(next_state(&state, first).is_err());
    assert!(next_state(&state, "").is_err());
    Ok(())
}
