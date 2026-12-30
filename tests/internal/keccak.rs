//! K01–K04. All states are synthetic or published reference data.

use super::{RHO, ROUND_CONSTANTS, chi, permute, pi, rho, round, theta};
use crate::tests::decode_hex;

#[path = "keccak_reference.rs"]
mod reference;

type State = [u64; 25];
type Check<T> = Result<T, &'static str>;

fn lanes(bytes: &[u8; 200]) -> State {
    let mut state = [0; 25];
    for (lane, &chunk) in state.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(chunk);
    }
    state
}

fn bytes(state: &State) -> [u8; 200] {
    let mut out = [0; 200];
    for (chunk, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *chunk = lane.to_le_bytes();
    }
    out
}

// XKCP prints intermediate lanes as integers, but inputs and outputs as bytes.
fn words<const N: usize>(text: &str) -> Check<[u64; N]> {
    let mut fields = text.split(' ');
    let mut values = [0; N];
    for value in &mut values {
        let digits = fields.next().ok_or("missing word")?;
        *value = u64::from_be_bytes(decode_hex(digits)?);
    }
    if fields.next().is_some() {
        return Err("extra word");
    }
    Ok(values)
}

#[test]
fn xkcp_rounds_and_outputs() -> Check<()> {
    let mut records = include_str!("../vectors/keccak-f1600.txt").lines();
    let mut next = |tag: &str| {
        records
            .next()
            .and_then(|row| row.strip_prefix(tag))
            .ok_or("missing XKCP record")
    };
    let constants = words::<24>(next("rc ")?)?;
    assert_eq!(ROUND_CONSTANTS, constants);
    let mut offsets = next("rho ")?.split(' ');
    for rotation in RHO {
        assert_eq!(
            offsets.next().ok_or("missing offset")?.parse(),
            Ok(rotation)
        );
    }
    assert!(offsets.next().is_none());

    let mut previous = [0; 200];
    for sample in 0..2 {
        let input = decode_hex::<200>(next("input ")?)?;
        assert_eq!(input, previous);
        let mut trace = lanes(&input);
        for (index, constant) in constants.iter().enumerate() {
            let (number, row) = next("")?.split_once(' ').ok_or("missing round number")?;
            assert_eq!(number.parse(), Ok(index));
            let expected = words::<25>(row)?;
            round(&mut trace, *constant);
            for (i, (actual, wanted)) in trace.iter().zip(expected).enumerate() {
                assert_eq!(
                    *actual,
                    wanted,
                    "sample {sample}, round {index}, ({},{})",
                    i % 5,
                    i / 5
                );
            }
        }
        let output = decode_hex::<200>(next("output ")?)?;
        assert_eq!(bytes(&trace), output);
        let mut state = lanes(&input);
        permute(&mut state);
        assert_eq!(bytes(&state), output, "full permutation {sample}");
        previous = output;
    }
    assert!(records.next().is_none());
    Ok(())
}

#[test]
fn all_bit_positions_and_pi_destinations() -> Check<()> {
    // Bits 0, 63, 64 and 1599 pin down the byte order at both ends and a lane boundary.
    let mut edge = [0; 200];
    edge[0] = 1;
    edge[7] = 0x80;
    edge[8] = 1;
    edge[199] = 0x80;
    let state = lanes(&edge);
    assert_eq!(state[0], (1 << 63) | 1);
    assert_eq!(state[1], 1);
    assert_eq!(state[24], 1 << 63);

    let mut sources = [false; 25];
    let mut destinations = [false; 25];
    for (src, dest, offset) in reference::moves() {
        let seen = sources.get_mut(src).ok_or("invalid source")?;
        assert!(!*seen);
        *seen = true;
        let used = destinations.get_mut(dest).ok_or("invalid destination")?;
        assert!(!*used);
        *used = true;
        for z in 0..64 {
            let mut input = [0; 200];
            *input.get_mut(8 * src + z / 8).ok_or("invalid byte")? = 1 << (z % 8);
            let mut state = lanes(&input);
            assert_eq!(state.get(src), Some(&(1_u64 << z)));
            assert_eq!(bytes(&state), input);
            rho(&mut state);
            let mut expected = [0; 25];
            *expected.get_mut(dest).ok_or("invalid destination")? = 1_u64 << ((z + offset) % 64);
            assert_eq!(pi(&state).as_flattened(), expected, "lane {src}, bit {z}");
        }
    }
    assert_eq!(sources, [true; 25]);
    assert_eq!(destinations, [true; 25]);
    Ok(())
}

#[test]
fn published_zero_state_checkpoints() {
    let mut state = [0; 25];
    round(&mut state, ROUND_CONSTANTS[0]);
    let mut expected = [0; 25];
    expected[0] = 1;
    assert_eq!(state, expected);

    // Chapter 004 §7, Round 1, After theta.
    theta(&mut state);
    assert_eq!(state.first_chunk::<5>(), Some(&[1, 1, 0, 0, 2]));
}

#[test]
fn published_abc_example() {
    // Chapter 004 §§1–7. This is one fixed, already padded block.
    let mut input = [0_u8; 200];
    input[0] = 0x61;
    input[1] = 0x62;
    input[2] = 0x63;
    input[3] = 0x06;
    input[135] = 0x80;
    let mut state = lanes(&input);
    assert_eq!(state[0], 0x0663_6261);
    assert_eq!(state[16], 1 << 63);
    assert_eq!(state[17], 0);

    let mut first = state;
    theta(&mut first);
    assert_eq!(first[17], 1 << 63);
    rho(&mut first);
    assert_eq!(first[17], 0x4000);
    let rows = pi(&first);
    assert_eq!(
        rows[3],
        [
            0x0066_3626_1000_0000,
            0x0000_0010_0000_0000,
            0x0000_0019_8d89_8400,
            0x4000,
            0,
        ]
    );
    assert_eq!(chi(rows[3])[3], 0x0066_3626_1000_4000);
    assert_eq!(chi(rows[0])[0], 0x0000_0400_0663_6260);
    let mut round_zero = state;
    round(&mut round_zero, ROUND_CONSTANTS[0]);
    assert_eq!(round_zero[0], 0x0000_0400_0663_6261);
    assert_eq!(round_zero[18], 0x0066_3626_1000_4000);

    permute(&mut state);
    assert_eq!(
        state.first_chunk::<4>(),
        Some(&[
            0xb225_e24f_a75d_983a,
            0xbd90_d36b_2d17_5c04,
            0x5b52_9d3e_6e08_5f85,
            0x3215_4311_45e2_bf46,
        ])
    );
}

#[test]
fn nist_state_transitions() -> Check<()> {
    // Chapter 003 replays these transitions. Here we compute each from scratch.
    let mut lines = include_str!("../vectors/shake256-1600.txt").lines();
    for i in 1..=5 {
        let row = lines.next().ok_or("missing NIST pair")?;
        let (before, after) = row.split_once(' ').ok_or("missing NIST output")?;
        let mut state = lanes(&decode_hex(before)?);
        permute(&mut state);
        assert_eq!(
            bytes(&state),
            decode_hex::<200>(after)?,
            "NIST transition {i}"
        );
    }
    assert_eq!(lines.count(), 1, "expected only the final XOF output");
    Ok(())
}

#[test]
fn asymmetric_state_matches_bit_model() -> Check<()> {
    let mut input = [0; 200];
    for (byte, value) in input.iter_mut().zip(0_u8..200) {
        *byte = value;
    }
    let mut state = lanes(&input);
    let mut model = reference::unpack(&state);
    for (i, &constant) in ROUND_CONSTANTS.iter().enumerate() {
        round(&mut state, constant);
        reference::round(&mut model, constant)?;
        assert_eq!(state, reference::pack(&model), "round {i}");
    }
    Ok(())
}
