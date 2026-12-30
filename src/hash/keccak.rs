//! Keccak-f[1600], FIPS 202 §3. A[x,y] occupies lane x + 5*y.

// Rotation counts in source order, reduced modulo the 64-bit lane width.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, // y = 0
    36, 44, 6, 55, 20, // y = 1
    3, 10, 43, 25, 39, // y = 2
    41, 45, 15, 21, 8, // y = 3
    18, 2, 61, 56, 14, // y = 4
];

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

fn theta(state: &mut [u64; 25]) {
    // The 25 lanes form exactly five rows. Read all columns before writing.
    let (rows, _) = state.as_chunks_mut::<5>();
    let mut parity = [0_u64; 5];
    for row in rows.iter() {
        for (column, lane) in parity.iter_mut().zip(row) {
            *column ^= lane;
        }
    }

    let [a, b, c, d, e] = parity;
    let delta = [
        e ^ b.rotate_left(1),
        a ^ c.rotate_left(1),
        b ^ d.rotate_left(1),
        c ^ e.rotate_left(1),
        d ^ a.rotate_left(1),
    ];
    for row in rows {
        for (lane, change) in row.iter_mut().zip(&delta) {
            *lane ^= change;
        }
    }
}

fn rho(state: &mut [u64; 25]) {
    for (lane, &offset) in state.iter_mut().zip(&RHO) {
        *lane = lane.rotate_left(offset);
    }
}

// Each destination (x, y) reads source ((x + 3*y) mod 5, x).
// Constant indices make all 25 bounds visible to the compiler.
fn pi(a: &[u64; 25]) -> [[u64; 5]; 5] {
    [
        [a[0], a[6], a[12], a[18], a[24]],
        [a[3], a[9], a[10], a[16], a[22]],
        [a[1], a[7], a[13], a[19], a[20]],
        [a[4], a[5], a[11], a[17], a[23]],
        [a[2], a[8], a[14], a[15], a[21]],
    ]
}

fn chi([a, b, c, d, e]: [u64; 5]) -> [u64; 5] {
    [
        a ^ (!b & c),
        b ^ (!c & d),
        c ^ (!d & e),
        d ^ (!e & a),
        e ^ (!a & b),
    ]
}

fn round(state: &mut [u64; 25], constant: u64) {
    theta(state);
    rho(state);
    let rows = pi(state);
    for (dest, &old) in state.as_chunks_mut::<5>().0.iter_mut().zip(&rows) {
        *dest = chi(old);
    }
    state[0] ^= constant; // ι
}

/// Apply all 24 rounds in place to a non-sensitive state.
///
/// Every bit pattern is valid. Bit zero is the low bit of lane zero.
/// This fixed-size operation has no allocation or error path.
pub(super) fn permute(state: &mut [u64; 25]) {
    for &constant in &ROUND_CONSTANTS {
        round(state, constant);
    }
}

#[cfg(test)]
#[path = "../../tests/internal/keccak.rs"]
mod tests;
