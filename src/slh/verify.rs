//! FIPS 205 Algorithms 20 and 24 for pure SLH-DSA on public inputs.

mod hash;
mod sha2;

use super::{Layout, PublicKey, Signature, SlhDsa};
use hash::{Domain, MessageHash};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VerifyError {
    Length,
    Invariant,
}

use VerifyError::Invariant;
type Checked<T> = Result<T, VerifyError>;

// Table 2 bounds n by 32. Only the first n bytes enter a hash or comparison.
struct Node([u8; 32]);

impl Node {
    fn from_bytes(data: &[u8]) -> Checked<Self> {
        let mut node = Self([0; 32]);
        node.0
            .get_mut(..data.len())
            .ok_or(Invariant)?
            .copy_from_slice(data);
        Ok(node)
    }

    fn bytes(&self, n: usize) -> Checked<&[u8]> {
        self.0.get(..n).ok_or(Invariant)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    layer: u8,
    tree: u64,
    leaf: u32,
}

impl Position {
    // Algorithm 13. Each layer consumes exactly h' low tree bits.
    fn ascend(&mut self, height: usize) -> Checked<()> {
        self.leaf = u32::try_from(self.tree & ((1_u64 << height) - 1)).map_err(|_| Invariant)?;
        self.tree >>= height;
        self.layer += 1;
        Ok(())
    }
}

impl Layout {
    fn digest_len(&self) -> usize {
        (self.k * self.a).div_ceil(8)
            + ((self.layers - 1) * self.height).div_ceil(8)
            + self.height.div_ceil(8)
    }

    fn split_digest<'a>(&self, digest: &'a [u8]) -> Checked<(&'a [u8], Position)> {
        if digest.len() != self.digest_len() {
            return Err(Invariant);
        }
        let tree_bits = (self.layers - 1) * self.height;
        let (md, rest) = digest.split_at((self.k * self.a).div_ceil(8));
        let (tree, leaf) = rest.split_at(tree_bits.div_ceil(8));
        // Each integer occupies at most eight bytes. 256f needs all 64
        // tree bits, so form the mask by shifting an all-ones word right.
        let to_int = |s: &[u8]| s.iter().fold(0_u64, |acc, &b| (acc << 8) | u64::from(b));
        let tree = to_int(tree) & (u64::MAX >> (64 - tree_bits));
        let leaf = to_int(leaf) & ((1_u64 << self.height) - 1);
        let leaf = u32::try_from(leaf).map_err(|_| Invariant)?;
        Ok((
            md,
            Position {
                layer: 0,
                tree,
                leaf,
            },
        ))
    }
}

// Algorithm 4, base 2^a, most significant bit first. a <= 14, k <= 35.
// Read only the required digits, leaving any low padding bits unused.
fn fors_indices(md: &[u8], layout: &Layout) -> Checked<[u32; 35]> {
    let mut indices = [0; 35];
    let mut bits = md
        .iter()
        .flat_map(|&b| (0..8).rev().map(move |i| (b >> i) & 1));
    for index in indices.get_mut(..layout.k).ok_or(Invariant)? {
        for _ in 0..layout.a {
            *index = (*index << 1) | u32::from(bits.next().ok_or(Invariant)?);
        }
    }
    Ok(indices)
}

// Algorithm 8. At most 64 nibbles and a checksum <= 960. Writing the
// three nibbles directly is equivalent to shifting left four bits and
// taking the first three base-16 digits of the two big-endian bytes.
fn wots_digits(message: &[u8]) -> Checked<[u8; 67]> {
    let mut digits = [0; 67];
    let mut checksum = 0_u16;
    let mut dst = digits.iter_mut();
    for &byte in message {
        for digit in [byte >> 4, byte & 15] {
            *dst.next().ok_or(Invariant)? = digit;
            checksum += u16::from(15 - digit);
        }
    }
    let [high, low] = checksum.to_be_bytes();
    for digit in [high, low >> 4, low & 15] {
        *dst.next().ok_or(Invariant)? = digit;
    }
    Ok(digits)
}

impl PublicKey<'_> {
    // Algorithms 11 and 17 share the same path walk. FORS uses global
    // indices and preserves the key pair field. XMSS clears that field.
    fn path(
        &self,
        pos: Position,
        mut index: u32,
        mut node: Node,
        auth: &[u8],
        domain: fn(u32, u32) -> Domain,
    ) -> Checked<Node> {
        let n = self.seed().len();
        let mut siblings = auth.chunks_exact(n);
        if !siblings.remainder().is_empty() {
            return Err(Invariant);
        }
        for (height, sibling) in (1_u32..).zip(&mut siblings) {
            let current = node.bytes(n)?;
            let (left, right) = if index & 1 == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            index >>= 1;
            node = self.node(pos, domain(height, index), left, right)?;
        }
        Ok(node)
    }

    fn fors_root(&self, pos: Position, index: u32, group: &[u8]) -> Checked<Node> {
        let (field, auth) = group.split_at_checked(self.seed().len()).ok_or(Invariant)?;
        let leaf = self.node(pos, Domain::Fors(0, index), field, &[])?;
        self.path(pos, index, leaf, auth, Domain::Fors)
    }

    fn fors_pk(&self, pos: Position, md: &[u8], sig: &[u8], p: &Layout) -> Checked<Node> {
        let indices = fors_indices(md, p)?;
        let mut storage = [0; 35 * 32];
        let roots = storage.get_mut(..p.k * p.n).ok_or(Invariant)?;
        let groups = sig.chunks_exact((p.a + 1) * p.n);
        if groups.len() != p.k || !groups.remainder().is_empty() {
            return Err(Invariant);
        }
        for (i, ((group, local), dst)) in groups
            .zip(indices)
            .zip(roots.chunks_exact_mut(p.n))
            .enumerate()
        {
            // k <= 35, a <= 14. The index is global across all k trees.
            let index = (u32::try_from(i).map_err(|_| Invariant)? << p.a) | local;
            let root = self.fors_root(pos, index, group)?;
            dst.copy_from_slice(root.bytes(p.n)?);
        }
        self.node(pos, Domain::ForsRoots, roots, &[])
    }

    fn wots_pk(&self, pos: Position, message: &Node, wots: &[u8]) -> Checked<Node> {
        let n = self.seed().len();
        let digits = wots_digits(message.bytes(n)?)?;
        if wots.len() != (2 * n + 3) * n {
            return Err(Invariant);
        }
        let mut storage = [0; 67 * 32];
        let ends = storage.get_mut(..wots.len()).ok_or(Invariant)?;
        let pairs = wots.chunks_exact(n).zip(ends.chunks_exact_mut(n));
        for (i, ((field, dst), digit)) in pairs.zip(digits).enumerate() {
            let chain = u32::try_from(i).map_err(|_| Invariant)?;
            let mut value = Node::from_bytes(field)?;
            for step in u32::from(digit)..15 {
                value = self.node(pos, Domain::WotsStep(chain, step), value.bytes(n)?, &[])?;
            }
            dst.copy_from_slice(value.bytes(n)?);
        }
        self.node(pos, Domain::WotsPk, ends, &[])
    }

    #[cfg(test)]
    fn root_from_signature(
        &self,
        sig: &Signature<'_>,
        ctx: &[u8],
        message: &[u8],
    ) -> Checked<Node> {
        let mut hash = MessageHash::new(self, sig.randomizer(), ctx)?;
        hash.update(message)?;
        self.root_from_hash(sig, hash)
    }

    fn root_from_hash(&self, sig: &Signature<'_>, hash: MessageHash) -> Checked<Node> {
        let p = self.parameter_set().layout();
        let mut buf = [0; 49];
        let digest = buf.get_mut(..p.digest_len()).ok_or(Invariant)?;
        hash.finish(sig.randomizer(), self.seed(), digest)?;
        let (md, mut pos) = p.split_digest(digest)?;
        let mut node = self.fors_pk(pos, md, sig.fors(), &p)?;
        for i in 0..p.layers {
            if i != 0 {
                pos.ascend(p.height)?;
            }
            let layer = sig.layer(i).ok_or(Invariant)?;
            let leaf = self.wots_pk(pos, &node, layer.wots())?;
            node = self.path(pos, pos.leaf, leaf, layer.auth(), Domain::Tree)?;
        }
        Ok(node)
    }
}

/// A single pure verification. The caller bounds total input and the number
/// of updates, and discards this state on any incomplete or failed read.
pub(crate) struct Verification<'a> {
    key: PublicKey<'a>,
    sig: Signature<'a>,
    hash: MessageHash,
}

impl Verification<'_> {
    /// Append public message bytes. A length error permanently fails the state.
    pub(crate) fn update(&mut self, message_part: &[u8]) -> Checked<()> {
        self.hash.update(message_part)
    }

    /// Only the complete root comparison can establish a valid signature.
    pub(crate) fn finish(self) -> Checked<bool> {
        let root = self.key.root_from_hash(&self.sig, self.hash)?;
        Ok(root.bytes(self.key.root().len())? == self.key.root())
    }
}

impl SlhDsa {
    /// Validate lengths and absorb the pure-mode prefix. Only the public key
    /// and signature stay borrowed. None means invalid public input.
    pub(crate) fn start_verify<'a>(
        self,
        pk: &'a [u8],
        ctx: &[u8],
        signature: &'a [u8],
    ) -> Checked<Option<Verification<'a>>> {
        if ctx.len() > 255 {
            return Ok(None);
        }
        let (Some(key), Some(sig)) = (self.decode_public_key(pk), self.decode_signature(signature))
        else {
            return Ok(None);
        };
        let hash = MessageHash::new(&key, sig.randomizer(), ctx)?;
        Ok(Some(Verification { key, sig, hash }))
    }

    /// Pure, byte-aligned verification with an explicit hash family.
    /// Invalid public inputs return false. Execution errors are distinct.
    pub(crate) fn verify(
        self,
        pk: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Checked<bool> {
        let Some(mut state) = self.start_verify(pk, ctx, signature)? else {
            return Ok(false);
        };
        state.update(message)?;
        state.finish()
    }
}

type Verify = fn(SlhDsa, &[u8], &[u8], &[u8], &[u8]) -> Checked<bool>;
const _: Verify = SlhDsa::verify;

#[cfg(test)]
#[path = "../../tests/internal/slh_acvp.rs"]
mod acvp;

#[cfg(test)]
#[path = "../../tests/internal/streaming_slh.rs"]
mod streaming;

#[cfg(test)]
#[path = "../../tests/internal/slh_verify.rs"]
mod tests;
