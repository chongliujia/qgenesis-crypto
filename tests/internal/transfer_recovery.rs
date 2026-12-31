//! F72. One fixed signed transfer, a trusted clock and a single A -> B rotation.
//! Only this test harness knows about local files or ledger persistence.

extern crate std;

#[path = "transfer_process.rs"]
mod process;

use super::{
    Accounts, Body, COMMITTED, CONTEXT, Dsa65, Error, Failure, INITIAL, KeySlot, Reject, Scheme,
    samples, transfer,
};
use crate::{
    sha3::sha3_256,
    tests::decode_hex,
    verification::pin::{Pin, tests::ML_PINS},
};
use std::io;

const SCHEME: Scheme = Scheme::Ml(Dsa65);
const SIZE: usize = 191;
const ID: &str = "591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c";

#[derive(Debug, PartialEq, Eq)]
struct Receipt {
    id: [u8; 32],
    balances_and_next: [u64; 3],
}

fn expected_receipt() -> io::Result<Receipt> {
    Ok(Receipt {
        id: decode_hex(ID).map_err(io::Error::other)?,
        balances_and_next: COMMITTED,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Applied(Receipt),
    Duplicate(Receipt),
    Denied(Failure),
    Rotated,
}

#[derive(Clone, Copy)]
enum Event {
    SignedA(u64),
    SignedB(u64),
    Rotate,
}

#[derive(Debug, PartialEq, Eq)]
struct Record {
    generation: u64,
    clock: u64,
    state: [u64; 3],
    posted: Option<Body>,
}

const START: Record = Record {
    generation: 4,
    clock: 10,
    state: INITIAL,
    posted: None,
};

impl Record {
    fn encode(&self) -> [u8; SIZE] {
        let mut bytes = [0; SIZE];
        bytes[..4].copy_from_slice(b"QGT1");
        bytes[4..12].copy_from_slice(&self.generation.to_le_bytes());
        bytes[12..20].copy_from_slice(&self.clock.to_le_bytes());
        let [debit, credit, next] = self.state;
        bytes[20..28].copy_from_slice(&debit.to_le_bytes());
        bytes[28..36].copy_from_slice(&credit.to_le_bytes());
        bytes[36..44].copy_from_slice(&next.to_le_bytes());
        if let Some(body) = &self.posted {
            bytes[44] = 1;
            bytes[45..159].copy_from_slice(body);
        }
        let (data, digest) = bytes.split_at_mut(159);
        digest.copy_from_slice(&sha3_256(data));
        bytes
    }

    fn decode(input: &[u8]) -> Option<Self> {
        let bytes: &[u8; SIZE] = input.try_into().ok()?;
        let generation = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let clock = u64::from_le_bytes(bytes[12..20].try_into().ok()?);
        if !matches!((generation, clock), (4, 10..) | (5, 20..)) {
            return None;
        }
        // Only F01 is possible. Reconstruct the entire canonical image, including
        // all three account fields, the body (or zero padding) and the checksum.
        let (state, posted) = match bytes[44] {
            0 => (INITIAL, None),
            1 => (COMMITTED, Some(transfer())),
            _ => return None,
        };
        let record = Self {
            generation,
            clock,
            state,
            posted,
        };
        (record.encode() == *bytes).then_some(record)
    }

    fn classify(&mut self, body: &Body, result: Result<(), Failure>) -> Reply {
        let receipt = || Receipt {
            id: sha3_256(body),
            balances_and_next: self.state,
        };
        match result {
            Ok(()) => {
                self.posted = Some(*body);
                Reply::Applied(receipt())
            }
            Err(Failure::Ledger(Reject::Sequence)) if self.posted.as_ref() == Some(body) => {
                Reply::Duplicate(receipt())
            }
            Err(e) => Reply::Denied(e),
        }
    }

    fn handle(&mut self, event: Event) -> io::Result<Reply> {
        let [a, b] = samples::<1952, 3309>(1, "ML-DSA-65").map_err(io::Error::other)?;
        let mut first = [0; 1974];
        let mut second = [0; 1974];
        SCHEME
            .encode_spki(&a.key, &mut first)
            .ok_or_else(|| io::Error::other("DER A"))?;
        SCHEME
            .encode_spki(&b.key, &mut second)
            .ok_or_else(|| io::Error::other("DER B"))?;
        let [pa, pb] = ML_PINS;
        let origin = Pin {
            generation: 4,
            valid: 10..30,
            digest: decode_hex(pa).map_err(io::Error::other)?,
        };
        let digest = decode_hex(pb).map_err(io::Error::other)?;
        let successor = || Pin {
            generation: 5,
            valid: 20..40,
            digest,
        };
        let mut slot = KeySlot::from_spki(SCHEME, CONTEXT, origin, &first)
            .map_err(|_| io::Error::other("invalid pinned origin"))?;
        let mut history = [None; 8];
        if self.generation == 5 {
            slot.rotate_spki(20, 4, successor(), &second, &mut history)
                .map_err(|_| io::Error::other("could not restore rotation"))?;
        }
        slot.observe(self.clock)
            .map_err(|_| io::Error::other("invalid clock floor"))?;
        let mut accounts = Accounts::with_slot(slot);
        accounts.state = self.state;
        let body = transfer();
        let reply = match event {
            Event::Rotate => {
                match accounts
                    .slot
                    .rotate_spki(20, 4, successor(), &second, &mut history)
                {
                    Ok(()) => Reply::Rotated,
                    Err(e) => Reply::Denied(Failure::Verification(e)),
                }
            }
            Event::SignedA(now) | Event::SignedB(now) => {
                let sig = if matches!(event, Event::SignedA(_)) {
                    &a.signature
                } else {
                    &b.signature
                };
                let result = accounts.deliver(now, &body, sig);
                self.state = accounts.state;
                self.classify(&body, result)
            }
        };
        self.generation = accounts.slot.configuration().1.generation;
        self.clock = accounts.slot.status().1;
        Ok(reply)
    }
}

#[test]
fn journal_rejects_damage() -> io::Result<()> {
    let paid = Record {
        generation: 5,
        clock: 20,
        state: COMMITTED,
        posted: Some(transfer()),
    };
    // OpenSSL SHA3-256 on manually assembled bytes, independent of encode (F72.2).
    for (record, digest) in [
        (
            START,
            "9d0e36e37872d0bfa86a6d1c43b7e54416341f01c3da7c952d98fd9b9a3a32d0",
        ),
        (
            paid,
            "6011a5eafbb49c3271d14ccff896863e5e2358af8a08ad9d0025fea2bd9e5b37",
        ),
    ] {
        let bytes = record.encode();
        assert_eq!(
            bytes[159..],
            decode_hex::<32>(digest).map_err(io::Error::other)?
        );
        assert_eq!(Record::decode(&bytes).as_ref(), Some(&record));
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(Record::decode(&longer), None);
        for (offset, _) in bytes.iter().enumerate() {
            assert_eq!(Record::decode(bytes.split_at(offset).0), None);
            for bit in 0..8 {
                let mut changed = bytes;
                *changed
                    .get_mut(offset)
                    .ok_or_else(|| io::Error::other("offset"))? ^= 1 << bit;
                assert_eq!(
                    Record::decode(&changed),
                    None,
                    "corruption at {offset} bit {bit}"
                );
            }
        }
        for (index, value) in [
            (0, 0),
            (4, 6),
            (12, 9),
            (20, 0),
            (28, 0),
            (36, 0),
            (44, 2),
            (45, 3),
            (158, 1),
        ] {
            let mut changed = bytes;
            *changed
                .get_mut(index)
                .ok_or_else(|| io::Error::other("index"))? = value;
            let (data, hash) = changed.split_at_mut(159);
            hash.copy_from_slice(&sha3_256(data));
            assert_eq!(Record::decode(&changed), None, "inconsistent field {index}");
        }
    }
    assert_eq!(
        Record::decode(
            &Record {
                generation: 5,
                clock: 19,
                ..START
            }
            .encode()
        ),
        None
    );
    Ok(())
}

#[test]
fn rejection_preserves_clock_and_receipt() -> io::Result<()> {
    use Event::{Rotate, SignedA, SignedB};
    let denied = |error| Reply::Denied(Failure::Verification(error));
    let collision = || Err(Failure::Ledger(Reject::Sequence));
    let refused = || Reply::Denied(Failure::Ledger(Reject::Sequence));
    let mut r = START;
    assert_eq!(r.classify(&transfer(), collision()), refused());
    assert_eq!(r.handle(SignedA(14))?, Reply::Applied(expected_receipt()?));
    let mut other = transfer();
    other[98] ^= 1;
    assert_eq!(r.classify(&other, collision()), refused());
    for (event, reply, clock, generation) in [
        (SignedB(16), denied(Error::InvalidSignature), 16, 4),
        (SignedA(15), denied(Error::ClockRollback), 16, 4),
        (SignedA(16), Reply::Duplicate(expected_receipt()?), 16, 4),
        (Rotate, Reply::Rotated, 20, 5),
        (Rotate, denied(Error::Generation), 20, 5),
        (SignedA(20), denied(Error::InvalidSignature), 20, 5),
        (SignedB(21), Reply::Duplicate(expected_receipt()?), 21, 5),
        (SignedB(40), denied(Error::Expired), 40, 5),
        (SignedB(39), denied(Error::ClockRollback), 40, 5),
    ] {
        r = Record::decode(&r.encode()).ok_or_else(|| io::Error::other("restart"))?;
        assert_eq!(r.handle(event)?, reply);
        assert_eq!(
            r,
            Record {
                generation,
                clock,
                state: COMMITTED,
                posted: Some(transfer())
            }
        );
    }
    Ok(())
}
