//! FIPS 204 Algorithms 3 and 8, pure mode, public inputs only.

use super::{Absorber, MlDsa, PublicKey, SignatureParts, squeeze64};
use crate::poly::Poly8380417;
use crate::poly::ntt::{Ntt8380417, matrix::SampleError};

const Q: i64 = Poly8380417::Q;
const DRAW_LIMIT: usize = 221; // Appendix C, including the eight sign bytes.

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VerifyError {
    SamplingLimit,
    Invariant,
}

impl From<SampleError> for VerifyError {
    fn from(error: SampleError) -> Self {
        match error {
            SampleError::Limit => Self::SamplingLimit,
            SampleError::Index => Self::Invariant,
        }
    }
}

/// Incomplete pure verification. Only the public key and signature stay borrowed.
pub(crate) struct Verification<'a> {
    key: PublicKey<'a>,
    parts: SignatureParts<'a>,
    message: Absorber,
}

impl MlDsa {
    /// Pure, byte-aligned verification. Malformed inputs, including ctx over
    /// 255 bytes, are invalid. An execution error is a separate outcome.
    pub(crate) fn verify(
        self,
        pk: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Result<bool, VerifyError> {
        let Some(mut state) = self.start_verify(pk, ctx, signature)? else {
            return Ok(false);
        };
        state.update(message)?;
        state.finish()
    }

    /// Reject malformed public inputs before accepting any message fragments.
    pub(crate) fn start_verify<'a>(
        self,
        pk: &'a [u8],
        ctx: &[u8],
        signature: &'a [u8],
    ) -> Result<Option<Verification<'a>>, VerifyError> {
        let (Some(key), Some(parts)) =
            (self.decode_public_key(pk), self.decode_signature(signature))
        else {
            return Ok(None);
        };
        if !parts.accepts_z_norm() {
            return Ok(None);
        }
        Ok(key.start_mu(ctx).map(|message| Verification {
            key,
            parts,
            message,
        }))
    }
}

impl Verification<'_> {
    /// Absorb the next raw fragment. The caller bounds the entire message.
    pub(crate) fn update(&mut self, message_part: &[u8]) -> Result<(), VerifyError> {
        self.message.update(message_part);
        Ok(())
    }

    /// Consume the only state that can produce a verdict for this byte stream.
    pub(crate) fn finish(self) -> Result<bool, VerifyError> {
        let Self {
            key,
            parts,
            message,
        } = self;
        let set = parts.set;
        let mu = squeeze64(message);
        let challenge = set.challenge_ntt(parts.challenge())?;
        let mut hash = Absorber::shake256();
        hash.update(&mu);
        let mut encoded = [0; 192];
        for row in 0..set.rows() {
            let w = set.reconstruct(&key, &parts, &challenge, row)?;
            let hints = parts.hint(row).ok_or(VerifyError::Invariant)?;
            hash.update(set.encode_high(&w, hints, &mut encoded)?);
        }
        let mut digest = [0; 64];
        let expected = digest
            .get_mut(..parts.challenge().len())
            .ok_or(VerifyError::Invariant)?;
        hash.finalize().read(expected);
        Ok(expected == parts.challenge())
    }
}

impl MlDsa {
    fn challenge_ntt(self, seed: &[u8]) -> Result<Ntt8380417, VerifyError> {
        let mut hash = Absorber::shake256();
        hash.update(seed);
        let mut reader = hash.finalize();
        let mut draws = [0; DRAW_LIMIT];
        reader.read(&mut draws);
        let result = self.sample_in_ball(&draws);
        if result.is_err() {
            draws.fill(0);
            reader.discard();
        }
        result.map(|c| Ntt8380417::forward(&c))
    }

    // Algorithm 29. Rejected positions do not consume sign bits.
    fn sample_in_ball(self, draws: &[u8; DRAW_LIMIT]) -> Result<Poly8380417, VerifyError> {
        let tau = match self {
            Self::Dsa44 => 39,
            Self::Dsa65 => 49,
            Self::Dsa87 => 60,
        };
        let (signs, rest) = draws
            .split_first_chunk::<8>()
            .ok_or(VerifyError::Invariant)?;
        let signs = u64::from_le_bytes(*signs);
        let mut candidates = rest.iter().copied().map(usize::from);
        let mut c = [0; 256];
        for (bit, i) in (256 - tau..256).enumerate() {
            let Some(j) = candidates.find(|&j| j <= i) else {
                c.fill(0);
                return Err(VerifyError::SamplingLimit);
            };
            // Save c[j] before writing either position. j == i is allowed.
            let previous = *c.get(j).ok_or(VerifyError::Invariant)?;
            *c.get_mut(i).ok_or(VerifyError::Invariant)? = previous;
            // At most 60 signs. Store -1 as the canonical residue q-1.
            *c.get_mut(j).ok_or(VerifyError::Invariant)? =
                if (signs >> bit) & 1 == 0 { 1 } else { Q - 1 };
        }
        Ok(Poly8380417(c))
    }

    fn reconstruct(
        self,
        key: &PublicKey<'_>,
        sig: &SignatureParts<'_>,
        challenge: &Ntt8380417,
        row: usize,
    ) -> Result<Poly8380417, VerifyError> {
        // The 10-bit t1 field is at most 1023, so 8192*t1 <= q-1.
        let t1 = key.t1(row).ok_or(VerifyError::Invariant)?;
        let negative = Poly8380417(t1.map(|x| (-8192 * x).rem_euclid(Q)));
        let mut sum = challenge.mul(&Ntt8380417::forward(&negative));
        for col in 0..self.columns() {
            // A is already in NTT order. Recompute z per row to avoid
            // keeping a full transformed vector or matrix on the stack.
            let entry = self.matrix_entry(key.rho(), row, col)?;
            let z = sig.z(col).ok_or(VerifyError::Invariant)?;
            let response = Poly8380417(z.map(|x| x.rem_euclid(Q)));
            sum.add_assign(&entry.mul(&Ntt8380417::forward(&response)));
        }
        Ok(sum.inverse())
    }

    // Algorithms 36 and 40 for 0 <= r < q. At an exact half step the
    // positive low part wins. The last interval wraps around q, not q-1.
    fn use_hint(self, r: i64, hint: bool) -> i64 {
        let m = match self {
            Self::Dsa44 => 44,
            Self::Dsa65 | Self::Dsa87 => 16,
        };
        let step = (Q - 1) / m;
        let raw = (r + step / 2 - 1) / step;
        let (high, low) = if raw == m {
            (0, r - Q)
        } else {
            (raw, r - step * raw)
        };
        if !hint {
            high
        } else if low > 0 {
            (high + 1) % m
        } else {
            (high + m - 1) % m
        }
    }

    // Algorithm 28. Four 6-bit or 4-bit values fill exactly 3 or 2 bytes.
    fn encode_high<'a>(
        self,
        w: &Poly8380417,
        hints: &[u8],
        buffer: &'a mut [u8; 192],
    ) -> Result<&'a [u8], VerifyError> {
        let width = match self {
            Self::Dsa44 => 6,
            Self::Dsa65 | Self::Dsa87 => 4,
        };
        let out = buffer.get_mut(..32 * width).ok_or(VerifyError::Invariant)?;
        let mut positions = hints.iter().copied().peekable();
        let mut values = (0..=u8::MAX).zip(w.coefficients());
        for chunk in out.chunks_exact_mut(width / 2) {
            let mut word = 0_u32;
            for field in 0..4 {
                let (i, &r) = values.next().ok_or(VerifyError::Invariant)?;
                let hint = positions.next_if_eq(&i).is_some();
                let high =
                    u32::try_from(self.use_hint(r, hint)).map_err(|_| VerifyError::Invariant)?;
                // high <= 43 or 15, and the largest shift is 18 bits.
                word |= high << (width * field);
            }
            let bytes = word.to_le_bytes();
            chunk.copy_from_slice(bytes.get(..chunk.len()).ok_or(VerifyError::Invariant)?);
        }
        Ok(out)
    }
}

type Verify = fn(MlDsa, &[u8], &[u8], &[u8], &[u8]) -> Result<bool, VerifyError>;
const _: Verify = MlDsa::verify;

#[cfg(test)]
#[path = "../../../tests/internal/mldsa_acvp.rs"]
mod acvp;

#[cfg(test)]
#[path = "../../../tests/internal/streaming_mldsa.rs"]
mod stream_tests;

#[cfg(test)]
#[path = "../../../tests/internal/mldsa_verify.rs"]
mod tests;
