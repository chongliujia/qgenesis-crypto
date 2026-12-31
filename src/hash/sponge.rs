//! Byte-aligned FIPS 202 sponge. Only the permutation accesses the capacity.

use super::keccak;

#[derive(Clone, Copy)]
pub(super) enum Instance {
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
}

impl Instance {
    // All six rates are nonzero multiples of 8 bytes. Bound both reads
    // and writes to the rate portion of the 25-lane state.
    fn outer(self, state: &mut [u64; 25]) -> &mut [u64] {
        match self {
            Self::Sha3_224 => &mut state[..18],
            Self::Sha3_256 | Self::Shake256 => &mut state[..17],
            Self::Sha3_384 => &mut state[..13],
            Self::Sha3_512 => &mut state[..9],
            Self::Shake128 => &mut state[..21],
        }
    }

    // Domain bits in transmission order, followed by the first bit of pad10*1.
    fn suffix(self) -> u8 {
        match self {
            Self::Sha3_224 | Self::Sha3_256 | Self::Sha3_384 | Self::Sha3_512 => 0x06,
            Self::Shake128 | Self::Shake256 => 0x1f,
        }
    }

    pub(super) fn write(self, message: &[u8], output: &mut [u8]) {
        self.run(message, output, keccak::permute);
    }

    // Private so only the tests in this module can substitute a trace function.
    fn run(self, message: &[u8], output: &mut [u8], mut permute: impl FnMut(&mut [u64; 25])) {
        let mut state = [0; 25];
        let tail = self.full_blocks(&mut state, message, &mut permute);
        self.absorb(&mut state, tail);
        permute(&mut state);
        Reader {
            instance: self,
            state,
            position: 0,
        }
        .read_with(output, permute);
    }

    fn full_blocks<'a>(
        self,
        state: &mut [u64; 25],
        input: &'a [u8],
        mut permute: impl FnMut(&mut [u64; 25]),
    ) -> &'a [u8] {
        let mut blocks = input.chunks_exact(self.outer(state).len() * 8);
        for block in &mut blocks {
            self.absorb(state, block);
            permute(state);
        }
        blocks.remainder()
    }

    // A full rate block or the strictly shorter final tail, including zero bytes.
    fn absorb(self, state: &mut [u64; 25], input: &[u8]) {
        self.xor(state, 0, input);
        if input.len() < self.outer(state).len() * 8 {
            self.pad(state, input.len());
        }
    }

    // Both callers limit input to the remaining rate bytes. Only the first
    // and last lanes touched by an update can be partial.
    fn xor(self, state: &mut [u64; 25], position: usize, mut input: &[u8]) {
        let mut offset = position % 8;
        for lane in self.outer(state).iter_mut().skip(position / 8) {
            if input.is_empty() {
                break;
            }
            let mut bytes = [0; 8];
            let room = bytes.split_at_mut(offset).1;
            let n = room.len().min(input.len());
            let (part, rest) = input.split_at(n);
            room.split_at_mut(n).0.copy_from_slice(part);
            *lane ^= u64::from_le_bytes(bytes);
            input = rest;
            offset = 0;
        }
    }

    fn pad(self, state: &mut [u64; 25], position: usize) {
        // position < rate, so there is always at least one lane left.
        let mut lanes = self.outer(state).iter_mut().skip(position / 8);
        if let Some(first) = lanes.next() {
            *first ^= u64::from(self.suffix()) << (8 * (position % 8));
            // The suffix and the final bit can share a lane or even a byte.
            *lanes.last().unwrap_or(first) ^= 1 << 63;
        }
    }
}

/// In-progress sponge on non-sensitive bytes. Only a completed block permutes.
pub(crate) struct Absorber {
    instance: Instance,
    state: [u64; 25],
    position: usize,
}

impl Absorber {
    pub(crate) fn shake128() -> Self {
        Self {
            instance: Instance::Shake128,
            state: [0; 25],
            position: 0,
        }
    }

    pub(crate) fn shake256() -> Self {
        Self {
            instance: Instance::Shake256,
            state: [0; 25],
            position: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        if self.position != 0 {
            let rate = self.instance.outer(&mut self.state).len() * 8;
            let n = (rate - self.position).min(input.len());
            let (part, rest) = input.split_at(n);
            self.instance.xor(&mut self.state, self.position, part);
            self.position += n;
            if self.position < rate {
                return;
            }
            keccak::permute(&mut self.state);
            self.position = 0;
            input = rest;
        }
        let tail = self
            .instance
            .full_blocks(&mut self.state, input, keccak::permute);
        self.instance.xor(&mut self.state, 0, tail);
        self.position = tail.len();
    }

    pub(crate) fn finalize(mut self) -> Reader {
        self.instance.pad(&mut self.state, self.position);
        keccak::permute(&mut self.state);
        Reader {
            instance: self.instance,
            state: self.state,
            position: 0,
        }
    }
}

// Keep the inner absorber private to this module. A SHA-3 caller cannot
// obtain the reader or select a different domain or output length.
macro_rules! fixed_digest {
    ($name:ident, $bytes:literal) => {
        /// Incremental SHA-3 over non-sensitive byte strings.
        pub(crate) struct $name(Absorber);

        impl $name {
            pub(crate) fn new() -> Self {
                Self(Absorber {
                    instance: Instance::$name,
                    state: [0; 25],
                    position: 0,
                })
            }

            pub(crate) fn update(&mut self, input: &[u8]) {
                self.0.update(input);
            }

            pub(crate) fn finalize(self) -> [u8; $bytes] {
                let mut digest = [0; $bytes];
                self.0.finalize().read(&mut digest);
                digest
            }
        }
    };
}

fixed_digest!(Sha3_224, 28);
fixed_digest!(Sha3_256, 32);
fixed_digest!(Sha3_384, 48);
fixed_digest!(Sha3_512, 64);

/// A finalized sponge. Only SHAKE callers can continue reading.
pub(crate) struct Reader {
    instance: Instance,
    state: [u64; 25],
    position: usize,
}

impl Reader {
    pub(crate) fn read(&mut self, output: &mut [u8]) {
        self.read_with(output, keccak::permute);
    }

    fn read_with(&mut self, mut output: &mut [u8], mut permute: impl FnMut(&mut [u64; 25])) {
        let rate = self.instance.outer(&mut self.state).len() * 8;
        while !output.is_empty() {
            // Delay the next permutation until another byte is actually requested.
            if self.position == rate {
                permute(&mut self.state);
                self.position = 0;
            }
            let n = (rate - self.position).min(output.len());
            let (part, rest) = output.split_at_mut(n);
            let bytes = self
                .instance
                .outer(&mut self.state)
                .iter()
                .skip(self.position / 8)
                .flat_map(|lane| lane.to_le_bytes())
                .skip(self.position % 8);
            for (dest, byte) in part.iter_mut().zip(bytes) {
                *dest = byte;
            }
            self.position += n;
            output = rest;
        }
    }

    // Logical disposal of public data. These stores may be optimized away.
    pub(crate) fn discard(mut self) {
        self.reset_for_discard();
    }

    fn reset_for_discard(&mut self) {
        self.state.fill(0);
        self.position = 0;
    }
}

#[cfg(test)]
#[path = "../../tests/internal/sponge_core.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/internal/shake_stream.rs"]
mod stream_tests;
