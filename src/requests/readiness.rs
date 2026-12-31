//! Public source metadata and quotas only. No generator or random bytes.

use super::{Field, Plan};

// Only the two public identifiers can be copied, not the budget they identify.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Generation {
    pub(crate) provider: u64,
    pub(crate) process: u64,
}

pub(crate) struct Source {
    generation: Generation,
    strength_bits: usize,
    requests: usize,
    bytes: usize,
    ready: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Unavailable,
    Stale,
    Budget,
    Plan(super::Error),
}

impl Source {
    // The trusted host owns initialization, health checks and generation changes.
    pub(crate) fn initialized(
        generation: Generation,
        strength_bits: usize,
        requests: usize,
        bytes: usize,
    ) -> Self {
        Self {
            generation,
            strength_bits,
            requests,
            bytes,
            ready: true,
        }
    }

    pub(crate) fn invalidate(&mut self) {
        self.ready = false;
    }
}

impl Plan {
    pub(crate) fn check_source(
        &self,
        current: Generation,
        source: Option<&mut Source>,
        report: impl FnMut(Field, usize) -> Option<usize>,
    ) -> Result<(), Error> {
        if self.fields.is_empty() {
            return Ok(());
        }
        let source = source.filter(|s| s.ready).ok_or(Error::Unavailable)?;
        if source.generation != current {
            source.invalidate();
            return Err(Error::Stale);
        }
        if source.strength_bits < self.minimum_bits {
            return Err(Error::Plan(super::Error::Strength));
        }

        // Private plans have at most three fields, each at most 32 bytes.
        // Compute both balances before changing either of them.
        let fields = self.fields.len();
        let requests = source.requests.checked_sub(fields).ok_or(Error::Budget)?;
        let bytes = source
            .bytes
            .checked_sub(fields * self.width)
            .ok_or(Error::Budget)?;

        // A failed or unwound report cannot prove how much was consumed.
        // Charge the whole operation and restore readiness only on success.
        source.requests = requests;
        source.bytes = bytes;
        source.invalidate();
        self.check(source.strength_bits, report)
            .map_err(Error::Plan)?;
        source.ready = true;
        Ok(())
    }
}

const _: fn(Generation, usize, usize, usize) -> Source = Source::initialized;
const _: fn(&mut Source) = Source::invalidate;
const _: fn(&Plan, Generation, Option<&mut Source>, super::Reporter) -> Result<(), Error> =
    Plan::check_source;

#[cfg(test)]
#[path = "../../tests/internal/source_readiness.rs"]
mod tests;
