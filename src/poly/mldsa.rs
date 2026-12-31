//! Borrowed FIPS 204 inputs and pure ML-DSA message representatives.
//! Only for non-sensitive public data. Neither parser authenticates a message.

use super::{Coefficients, MlDsa};
use crate::hash::Absorber;

pub(crate) mod verify;

type MessageRepresentative = [u8; 64];

pub(crate) struct PublicKey<'a> {
    rho: &'a [u8; 32],
    packed_t1: &'a [u8],
}

/// Decoded layout only. The response norm and challenge are separate checks.
pub(crate) struct SignatureParts<'a> {
    set: MlDsa,
    challenge: &'a [u8],
    packed_z: &'a [u8],
    indices: &'a [u8],
    ends: &'a [u8],
}

#[derive(Clone, Copy)]
enum Packing {
    T1,
    Z18,
    Z20,
}

impl Packing {
    fn width(self) -> usize {
        match self {
            Self::T1 => 10,
            Self::Z18 => 18,
            Self::Z20 => 20,
        }
    }

    // Algorithms 18 and 19. Each polynomial uses 256 * width / 8 bytes.
    fn unpack(self, input: &[u8], index: usize) -> Option<Coefficients> {
        let width = self.width();
        let mut rows = input.chunks_exact(32 * width);
        if index >= rows.len() {
            return None;
        }
        let mut out = super::unpack_fields(rows.nth(index)?, width)?;
        if matches!(self, Self::Z18 | Self::Z20) {
            for coefficient in &mut out {
                *coefficient = (1_i64 << (width - 1)) - *coefficient;
            }
        }
        Some(out)
    }
}

impl MlDsa {
    fn response_packing(self) -> Packing {
        match self {
            Self::Dsa44 => Packing::Z18,
            Self::Dsa65 | Self::Dsa87 => Packing::Z20,
        }
    }

    pub(crate) fn decode_public_key(self, pk: &[u8]) -> Option<PublicKey<'_>> {
        // Algorithm 23. Every 10-bit t1 field is a valid coefficient.
        let (rho, packed_t1) = pk.split_first_chunk::<32>()?;
        if packed_t1.len() != self.rows() * 32 * Packing::T1.width() {
            return None;
        }
        Some(PublicKey { rho, packed_t1 })
    }

    fn signature_layout(self) -> (usize, usize, usize, usize) {
        // Algorithm 27. All sizes are fixed by Table 1, totaling at most 4627.
        let (challenge_len, omega) = match self {
            Self::Dsa44 => (32, 80),
            Self::Dsa65 => (48, 55),
            Self::Dsa87 => (64, 75),
        };
        let z_len = self.columns() * 32 * self.response_packing().width();
        let total = challenge_len + z_len + omega + self.rows();
        (total, challenge_len, z_len, omega)
    }

    pub(crate) fn signature_bytes(self) -> usize {
        self.signature_layout().0
    }

    pub(crate) fn decode_signature(self, sig: &[u8]) -> Option<SignatureParts<'_>> {
        let (total, challenge_len, z_len, omega) = self.signature_layout();
        if sig.len() != total {
            return None;
        }
        let (challenge, tail) = sig.split_at(challenge_len);
        let (packed_z, hints) = tail.split_at(z_len);
        let (indices, ends) = hints.split_at(omega);

        // Algorithm 21. A reversed range or end beyond omega fails get().
        // Strict ordering restarts at each row, and empty rows are allowed.
        let mut start = 0;
        for end in ends.iter().copied().map(usize::from) {
            if !indices.get(start..end)?.is_sorted_by(|a, b| a < b) {
                return None;
            }
            start = end;
        }
        if indices.get(start..)?.iter().any(|&b| b != 0) {
            return None;
        }
        Some(SignatureParts {
            set: self,
            challenge,
            packed_z,
            indices,
            ends,
        })
    }
}

fn squeeze64(xof: Absorber) -> [u8; 64] {
    let mut out = [0; 64];
    xof.finalize().read(&mut out);
    out
}

impl<'a> PublicKey<'a> {
    pub(crate) fn rho(&self) -> &'a [u8; 32] {
        self.rho
    }

    pub(crate) fn t1(&self, index: usize) -> Option<Coefficients> {
        Packing::T1.unpack(self.packed_t1, index)
    }

    pub(crate) fn tr(&self) -> [u8; 64] {
        let mut xof = Absorber::shake256();
        xof.update(self.rho);
        xof.update(self.packed_t1);
        squeeze64(xof)
    }

    // Algorithms 3 and 8. Only raw message bytes follow the pure-mode prefix.
    fn start_mu(&self, ctx: &[u8]) -> Option<Absorber> {
        let len = u8::try_from(ctx.len()).ok()?;
        let mut xof = Absorber::shake256();
        xof.update(&self.tr());
        xof.update(&[0, len]);
        xof.update(ctx);
        Some(xof)
    }

    /// Algorithms 3 and 8, for byte-aligned messages without prehashing.
    pub(crate) fn mu(&self, ctx: &[u8], message: &[u8]) -> Option<MessageRepresentative> {
        let mut xof = self.start_mu(ctx)?;
        xof.update(message);
        Some(squeeze64(xof))
    }
}

// Keep the one-shot representative contract checked alongside the streaming path.
type Mu = fn(&PublicKey<'static>, &[u8], &[u8]) -> Option<MessageRepresentative>;
const _: Mu = PublicKey::mu;

impl<'a> SignatureParts<'a> {
    pub(crate) fn challenge(&self) -> &'a [u8] {
        self.challenge
    }

    pub(crate) fn z(&self, index: usize) -> Option<Coefficients> {
        self.set.response_packing().unpack(self.packed_z, index)
    }

    pub(crate) fn hint(&self, index: usize) -> Option<&'a [u8]> {
        let end = usize::from(*self.ends.get(index)?);
        let start = if index == 0 {
            0
        } else {
            usize::from(*self.ends.get(index - 1)?)
        };
        self.indices.get(start..end)
    }

    /// Check only the first condition in Algorithm 8, line 13.
    pub(crate) fn accepts_z_norm(&self) -> bool {
        (0..self.set.columns()).all(|i| self.z(i).is_some_and(|row| self.set.accepts_z_row(&row)))
    }
}

#[cfg(test)]
#[path = "../../tests/internal/mldsa.rs"]
mod tests;
