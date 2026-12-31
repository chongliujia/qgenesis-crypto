//! V97. Verify a bounded, independently ordered archive before delivering any message.

use super::{Registration, checkpoint, receipt};
use crate::verification::pin::Pin;

const CAPACITY: usize = 16;
type Bindings<'a> = [Option<receipt::Bound<'a, 'a>>; CAPACITY];

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Count,
    Layout(usize),
    Budget,
    Length,
    Receipt(usize, receipt::Error),
}

pub(crate) struct Entry<'a> {
    pub(crate) registration: Registration<'a>,
    pub(crate) retired: usize,
    pub(crate) message_bytes: usize,
    pub(crate) seal: [u8; 32],
}

struct Layout {
    snapshot: usize,
    signature: usize,
}

impl Entry<'_> {
    fn layout(&self, index: usize) -> Result<Layout, Error> {
        let config = &self.registration;
        if self.message_bytes > receipt::MAX_MESSAGE || config.der.len() != config.scheme.spki_len()
        {
            return Err(Error::Layout(index));
        }
        let snapshot = checkpoint::encoded_len(config, self.retired).ok_or(Error::Layout(index))?;
        let signature = config.scheme.signature_bytes();
        Ok(Layout {
            snapshot,
            signature,
        })
    }

    // Reuse the original byte slices. Only the public pin, including its two
    // u64 endpoints, needs a new value for the consuming recovery call.
    fn config(&self) -> Registration<'_> {
        let pin = &self.registration.pin;
        Registration {
            pin: Pin {
                generation: pin.generation,
                valid: pin.valid.clone(),
                digest: pin.digest,
            },
            ..self.registration
        }
    }
}

#[must_use]
pub(crate) struct Plan<'a> {
    entries: &'a [Entry<'a>],
    bytes: usize,
}

impl<'a> Plan<'a> {
    pub(crate) fn new(
        entries: &'a [Entry<'a>],
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        if entries.is_empty() || entries.len() > max_records.min(CAPACITY) {
            return Err(Error::Count);
        }
        let mut bytes = 0_usize;
        for (index, entry) in entries.iter().enumerate() {
            let layout = entry.layout(index)?;
            // At most 846 + 1,048,576 + 49,856 bytes in one validated entry.
            let size = layout.snapshot + entry.message_bytes + layout.signature;
            bytes = bytes
                .checked_add(size)
                .filter(|&n| n <= max_bytes)
                .ok_or(Error::Budget)?;
        }
        Ok(Self { entries, bytes })
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn bind<'m>(&self, mut bytes: &'m [u8]) -> Result<Bindings<'m>, Error> {
        if bytes.len() != self.bytes {
            return Err(Error::Length);
        }
        let mut bindings = [const { None }; CAPACITY];
        for (index, (entry, slot)) in self.entries.iter().zip(&mut bindings).enumerate() {
            let layout = entry.layout(index)?;
            let (snapshot, tail) = bytes
                .split_at_checked(layout.snapshot)
                .ok_or(Error::Length)?;
            let (message, tail) = tail
                .split_at_checked(entry.message_bytes)
                .ok_or(Error::Length)?;
            let (signature, rest) = tail
                .split_at_checked(layout.signature)
                .ok_or(Error::Length)?;
            *slot = Some(
                receipt::Bound::new(snapshot, &entry.seal, message, signature)
                    .map_err(|e| Error::Receipt(index, e))?,
            );
            bytes = rest;
        }
        if !bytes.is_empty() {
            return Err(Error::Length);
        }
        Ok(bindings)
    }

    pub(crate) fn verify(self, bytes: &[u8]) -> Result<Batch<'_>, Error> {
        let bindings = self.bind(bytes)?;
        let mut batch = Batch {
            messages: [&[]; CAPACITY],
            count: self.entries.len(),
        };
        for (index, (item, entry)) in bindings.into_iter().zip(self.entries).enumerate() {
            let checked = item
                .ok_or(Error::Length)?
                .verify(entry.config())
                .map_err(|e| Error::Receipt(index, e))?;
            *batch.messages.get_mut(index).ok_or(Error::Count)? = checked.into_message();
        }
        Ok(batch)
    }
}

pub(crate) struct Batch<'m> {
    messages: [&'m [u8]; CAPACITY],
    count: usize,
}

impl Batch<'_> {
    pub(crate) fn messages(&self) -> &[&[u8]] {
        // Only Plan::verify constructs a batch, with 1..=CAPACITY entries.
        self.messages.split_at(self.count).0
    }
}

type Prepare = fn(&'static [Entry<'static>], usize, usize) -> Result<Plan<'static>, Error>;
type Verify = for<'m> fn(Plan<'static>, &'m [u8]) -> Result<Batch<'m>, Error>;
const _: Prepare = Plan::new;
const _: Verify = Plan::verify;
const _: fn(&Plan<'static>) -> usize = Plan::bytes;
const _: for<'m> fn(&'m Batch<'static>) -> &'m [&'m [u8]] = Batch::messages;

#[cfg(test)]
#[path = "../../../tests/internal/receipt_archive.rs"]
mod tests;
