//! FIPS 205 §§4.2 and 11. The address is rebuilt from its named fields for
//! every invocation. Unused fields always start at zero.

use super::{
    Checked, Node, Position, PublicKey, SlhDsa, VerifyError,
    sha2::{Sha256, Sha512, sha256, sha512},
};
use crate::hash::Absorber;

#[derive(Clone, Copy)]
pub(super) enum Domain {
    WotsStep(u32, u32),
    WotsPk,
    Tree(u32, u32),
    Fors(u32, u32),
    ForsRoots,
}

impl Position {
    pub(super) fn address(self, domain: Domain) -> [u8; 32] {
        let (kind, key_pair, first, second) = match domain {
            Domain::WotsStep(chain, step) => (0, self.leaf, chain, step),
            Domain::WotsPk => (1, self.leaf, 0, 0),
            Domain::Tree(height, index) => (2, 0, height, index),
            Domain::Fors(height, index) => (3, self.leaf, height, index),
            Domain::ForsRoots => (4, self.leaf, 0, 0),
        };
        let mut out = [0; 32];
        // At most 22 layers and 64 significant tree bits (Table 2).
        out[3] = self.layer;
        out[8..16].copy_from_slice(&self.tree.to_be_bytes());
        out[19] = kind;
        out[20..24].copy_from_slice(&key_pair.to_be_bytes());
        out[24..28].copy_from_slice(&first.to_be_bytes());
        out[28..].copy_from_slice(&second.to_be_bytes());
        out
    }
}

pub(super) fn compressed(address: &[u8; 32]) -> [u8; 22] {
    let mut out = [0; 22];
    out[0] = address[3];
    out[1..9].copy_from_slice(&address[8..16]);
    out[9..].copy_from_slice(&address[19..]);
    out
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Absorber::shake256();
    for part in parts {
        xof.update(part);
    }
    xof.finalize().read(out);
}

type Digest<const N: usize> = fn(&[&[u8]]) -> Option<[u8; N]>;

// RFC 8017 B.2.1. At most two iterations (34 bytes from SHA-256).
fn mgf1<const N: usize>(
    hash: Digest<N>,
    r: &[u8],
    seed: &[u8],
    digest: &[u8; N],
    out: &mut [u8],
) -> Checked<()> {
    for (counter, chunk) in (0_u32..).zip(out.chunks_mut(N)) {
        let block = hash(&[r, seed, digest, &counter.to_be_bytes()]).ok_or(VerifyError::Length)?;
        chunk.copy_from_slice(block.split_at(chunk.len()).0);
    }
    Ok(())
}

pub(super) enum MessageHash {
    Shake(Absorber),
    Sha256(Sha256),
    Sha512(Sha512),
}

impl MessageHash {
    pub(super) fn new(key: &PublicKey<'_>, r: &[u8], ctx: &[u8]) -> Checked<Self> {
        let prefix = [
            0,
            u8::try_from(ctx.len()).map_err(|_| VerifyError::Invariant)?,
        ];
        let mut hash = match key.parameter_set() {
            SlhDsa::Shake(_) => Self::Shake(Absorber::shake256()),
            SlhDsa::Sha2(_) if key.seed().len() == 16 => Self::Sha256(Sha256::new()),
            SlhDsa::Sha2(_) => Self::Sha512(Sha512::new()),
        };
        for part in [r, key.seed(), key.root(), &prefix, ctx] {
            hash.update(part)?;
        }
        Ok(hash)
    }

    pub(super) fn update(&mut self, input: &[u8]) -> Checked<()> {
        match self {
            Self::Shake(hash) => hash.update(input),
            Self::Sha256(hash) => hash.update(input).ok_or(VerifyError::Length)?,
            Self::Sha512(hash) => hash.update(input).ok_or(VerifyError::Length)?,
        }
        Ok(())
    }

    pub(super) fn finish(self, r: &[u8], seed: &[u8], out: &mut [u8]) -> Checked<()> {
        match self {
            Self::Shake(hash) => hash.finalize().read(out),
            Self::Sha256(hash) => {
                let digest = hash.finish().ok_or(VerifyError::Length)?;
                mgf1(sha256, r, seed, &digest, out)?;
            }
            Self::Sha512(hash) => {
                let digest = hash.finish().ok_or(VerifyError::Length)?;
                mgf1(sha512, r, seed, &digest, out)?;
            }
        }
        Ok(())
    }
}

impl PublicKey<'_> {
    #[cfg(test)]
    pub(super) fn message_hash(
        &self,
        r: &[u8],
        ctx: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Checked<()> {
        let mut hash = MessageHash::new(self, r, ctx)?;
        hash.update(message)?;
        hash.finish(r, self.seed(), out)
    }

    // F and T have one input string. H takes two n-byte nodes in order.
    pub(super) fn node(
        &self,
        at: Position,
        domain: Domain,
        left: &[u8],
        right: &[u8],
    ) -> Checked<Node> {
        let seed = self.seed();
        let addr = at.address(domain);
        let mut node = Node([0; 32]);
        let out = node.0.get_mut(..seed.len()).ok_or(VerifyError::Invariant)?;
        match self.parameter_set() {
            SlhDsa::Shake(_) => shake(&[seed, &addr, left, right], out),
            SlhDsa::Sha2(_) => {
                let short = compressed(&addr);
                // F uses SHA-256 even in the 192 and 256 parameter sets.
                let single = matches!(domain, Domain::WotsStep(..) | Domain::Fors(0, _));
                let zeros = [0; 128];
                let block = if single || seed.len() == 16 { 64 } else { 128 };
                let pad = zeros.get(seed.len()..block).ok_or(VerifyError::Invariant)?;
                let parts = [seed, pad, &short, left, right];
                if block == 64 {
                    let digest = sha256(&parts).ok_or(VerifyError::Length)?;
                    out.copy_from_slice(digest.split_at(seed.len()).0);
                } else {
                    let digest = sha512(&parts).ok_or(VerifyError::Length)?;
                    out.copy_from_slice(digest.split_at(seed.len()).0);
                }
            }
        }
        Ok(node)
    }
}
