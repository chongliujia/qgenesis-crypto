//! FIPS 205 public input layouts and pure SLH-DSA verification.

pub(crate) mod verify;

/// Each row of FIPS 205 Table 2 has two distinct hash instantiations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlhDsa {
    Sha2(Shape),
    Shake(Shape),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Shape {
    S128,
    F128,
    S192,
    F192,
    S256,
    F256,
}

struct Layout {
    n: usize,
    layers: usize,
    height: usize,
    a: usize,
    k: usize,
    fors: usize,
    wots: usize,
    auth: usize,
}

impl Layout {
    fn signature_bytes(&self) -> usize {
        self.n + self.fors + self.layers * (self.wots + self.auth)
    }
}

impl SlhDsa {
    fn layout(self) -> Layout {
        let (Self::Sha2(shape) | Self::Shake(shape)) = self;
        // n, d, h', a, k in Table 2. Only these six tuples are valid.
        let (n, layers, height, a, k) = match shape {
            Shape::S128 => (16, 7, 9, 12, 14),
            Shape::F128 => (16, 22, 3, 6, 33),
            Shape::S192 => (24, 7, 9, 14, 17),
            Shape::F192 => (24, 22, 3, 8, 33),
            Shape::S256 => (32, 8, 8, 14, 22),
            Shape::F256 => (32, 17, 4, 9, 35),
        };
        Layout {
            n,
            layers,
            height,
            a,
            k,
            fors: k * (a + 1) * n,
            wots: (2 * n + 3) * n, // Section 5, lg w = 4
            auth: height * n,
        }
    }

    pub(crate) fn node_bytes(self) -> usize {
        self.layout().n
    }

    pub(crate) fn decode_public_key(self, bytes: &[u8]) -> Option<PublicKey<'_>> {
        let n = self.layout().n;
        if bytes.len() != 2 * n {
            return None;
        }
        let (seed, root) = bytes.split_at(n);
        Some(PublicKey {
            set: self,
            seed,
            root,
        })
    }

    pub(crate) fn signature_bytes(self) -> usize {
        self.layout().signature_bytes()
    }

    pub(crate) fn decode_signature(self, bytes: &[u8]) -> Option<Signature<'_>> {
        // Algorithm 20. The exact total, at most 49,856, bounds both splits.
        let p = self.layout();
        if bytes.len() != p.signature_bytes() {
            return None;
        }
        let (randomizer, rest) = bytes.split_at(p.n);
        let (fors, hypertree) = rest.split_at(p.fors);
        Some(Signature {
            set: self,
            randomizer,
            fors,
            hypertree,
        })
    }
}

pub(crate) struct PublicKey<'a> {
    set: SlhDsa,
    seed: &'a [u8],
    root: &'a [u8],
}

impl<'a> PublicKey<'a> {
    pub(crate) fn parameter_set(&self) -> SlhDsa {
        self.set
    }

    pub(crate) fn seed(&self) -> &'a [u8] {
        self.seed
    }

    pub(crate) fn root(&self) -> &'a [u8] {
        self.root
    }
}

pub(crate) struct Signature<'a> {
    set: SlhDsa,
    randomizer: &'a [u8],
    fors: &'a [u8],
    hypertree: &'a [u8],
}

impl<'a> Signature<'a> {
    pub(crate) fn parameter_set(&self) -> SlhDsa {
        self.set
    }

    pub(crate) fn randomizer(&self) -> &'a [u8] {
        self.randomizer
    }

    pub(crate) fn fors(&self) -> &'a [u8] {
        self.fors
    }

    /// Algorithms 11 and 13. Layer zero is the bottom XMSS signature.
    pub(crate) fn layer(&self, index: usize) -> Option<Layer<'a>> {
        let p = self.set.layout();
        if index >= p.layers {
            return None;
        }
        // The checked index bounds the end by the exact hypertree length.
        let width = p.wots + p.auth;
        let start = index * width;
        let (wots, auth) = self.hypertree.get(start..start + width)?.split_at(p.wots);
        Some(Layer { wots, auth })
    }
}

pub(crate) struct Layer<'a> {
    wots: &'a [u8],
    auth: &'a [u8],
}

impl<'a> Layer<'a> {
    pub(crate) fn wots(&self) -> &'a [u8] {
        self.wots
    }

    pub(crate) fn auth(&self) -> &'a [u8] {
        self.auth
    }
}

// Keep the private parameter choices and signature view type-checked.
const _: [fn(Shape) -> SlhDsa; 2] = [SlhDsa::Sha2, SlhDsa::Shake];
const _: [Shape; 6] = [
    Shape::S128,
    Shape::F128,
    Shape::S192,
    Shape::F192,
    Shape::S256,
    Shape::F256,
];
const _: fn(&Signature<'static>) -> SlhDsa = Signature::parameter_set;

#[cfg(test)]
#[path = "../tests/internal/slh.rs"]
mod tests;
