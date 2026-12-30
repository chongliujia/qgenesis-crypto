//! FIPS 202 Algorithms 1–5 on 64 separate bit planes. No word rotations or
//! permutation tables from the library. XKCP separately checks the constants.

use super::{Check, State};

type Plane = [bool; 25];
type Planes = [Plane; 64];

pub(super) fn unpack(state: &State) -> Planes {
    core::array::from_fn(|z| state.map(|lane| (lane >> z) & 1 != 0))
}

pub(super) fn pack(planes: &Planes) -> State {
    let mut result = [0; 25];
    for plane in planes.iter().rev() {
        for (word, bit) in result.iter_mut().zip(plane) {
            *word = (*word << 1) | u64::from(*bit);
        }
    }
    result
}

// Algorithm 2 walks the 24 non-origin sources and computes each destination.
pub(super) fn moves() -> impl Iterator<Item = (usize, usize, usize)> {
    let (mut x, mut y) = (1, 0);
    let walk = (0..24).map(move |t| {
        let source = x + 5 * y;
        (x, y) = (y, (2 * x + 3 * y) % 5);
        (source, x + 5 * y, ((t + 1) * (t + 2) / 2) % 64)
    });
    core::iter::once((0, 0, 0)).chain(walk)
}

fn parity(plane: &Plane, column: usize) -> bool {
    plane.iter().skip(column).step_by(5).filter(|&&b| b).count() % 2 == 1
}

pub(super) fn round(planes: &mut Planes, constant: u64) -> Check<()> {
    let mut mixed = [[false; 25]; 64];
    for (z, (plane, out)) in planes.iter().zip(&mut mixed).enumerate() {
        let previous = planes.get((z + 63) % 64).ok_or("missing previous plane")?;
        for (i, (bit, dest)) in plane.iter().zip(out).enumerate() {
            *dest = bit ^ parity(plane, (i + 4) % 5) ^ parity(previous, (i + 1) % 5);
        }
    }

    for (source, dest, offset) in moves() {
        for (z, plane) in mixed.iter().enumerate() {
            let target = planes.get_mut((z + offset) % 64).ok_or("invalid plane")?;
            *target.get_mut(dest).ok_or("invalid destination")? =
                *plane.get(source).ok_or("invalid source")?;
        }
    }

    for (z, plane) in planes.iter_mut().enumerate() {
        for row in plane.as_chunks_mut::<5>().0 {
            let old = *row;
            for (x, bit) in row.iter_mut().enumerate() {
                if old.get((x + 1) % 5) == Some(&false) && old.get((x + 2) % 5) == Some(&true) {
                    *bit = !*bit;
                }
            }
        }
        plane[0] ^= (constant >> z) & 1 != 0;
    }
    Ok(())
}
