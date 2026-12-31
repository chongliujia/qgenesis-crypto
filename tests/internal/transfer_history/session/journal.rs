//! H107. Rebuild the ledger from the exact public frames in the selected record.

extern crate std;

use super::{
    Batch::{self, A, B},
    Check, Corpus, FRAME, History, ORDER, SECOND, START, Session, THIRD, Verifier, registration,
    stream,
};
use crate::{sha3::sha3_256, tests::decode_hex};
use std::vec::Vec;

// H107.3. Frozen OpenSSL answers, independent of the record writer.
const SNAPSHOT: &str = "aa26f7651e145dece46e7e196872d426758fd363a0afede9c1a1ddd9ec0b2854";
const PREFIX: usize = 6;
const FRAMES: usize = PREFIX + 95;

pub(super) fn head(last: Option<Batch>) -> Check<[u8; 38]> {
    decode_hex(match last {
        None => "5147423100ffe21625dd5201e7c964e916370da2b4cfce4da9cbdbfdc58f95bfc3009dace5df",
        Some(A) => "5147423101fe66e375cc0bfbcc87661b8b45994acc44693688f99259a64b2ae879f14e093c5a",
        Some(B) => "5147423102fd90a50313240c3a34ef41c11c4fa17da4d2c99b2d9d0edb12b27a2c26aeb4eac9",
    })
}

pub(super) fn decode(bytes: &[u8]) -> Check<Option<Batch>> {
    for last in [None, Some(A), Some(B)] {
        if bytes == head(last)? {
            return Ok(last);
        }
    }
    Err("head")
}

pub(super) fn size(last: Option<Batch>) -> usize {
    match last {
        None => 0,
        Some(A) => 6955,
        Some(B) => 17236,
    }
}

pub(super) struct Journal<'a> {
    live: Session<'a>,
    stored: Vec<u8>,
}

impl<'a> Journal<'a> {
    pub(super) fn restore(corpus: &'a Corpus, last: Option<Batch>, stored: &[u8]) -> Check<Self> {
        if stored.len() != size(last) {
            return Err("record");
        }
        let live = if let Some(batch) = last {
            let expected = head(last)?;
            let (prefix, digest) = expected.split_at(PREFIX);
            if !stored.starts_with(prefix) || sha3_256(stored) != digest {
                return Err("record");
            }
            // Both allowed sizes contain the full six-byte tag and QGV1.
            let (header, frames) = stored.split_at(FRAMES);
            replay(corpus, batch, header.split_at(PREFIX).1, frames)?
        } else {
            Session::new(corpus)?
        };
        Ok(Self {
            live,
            stored: stored.to_vec(),
        })
    }

    pub(super) fn submit(&mut self, batch: Batch, bytes: &[u8]) -> Check<bool> {
        if bytes.len() != batch.plan().len() * FRAME {
            return Err("length");
        }
        let retry = self.live.last == Some(batch);
        let expected = head(Some(batch))?;
        let previous = if self.live.last.is_some() {
            self.stored.get(FRAMES..).ok_or("record")?
        } else {
            &[]
        };
        // H106 stages the whole batch. No fallible checks after it commits.
        let mut input = bytes;
        self.live.receive(batch, &mut input, 14)?;
        if retry {
            return Ok(false);
        }
        let mut next = Vec::with_capacity(size(Some(batch)));
        next.extend_from_slice(expected.split_at(PREFIX).0);
        next.extend_from_slice(self.live.signer.checkpoint().as_bytes());
        next.extend_from_slice(previous);
        next.extend_from_slice(bytes);
        self.stored = next;
        Ok(true)
    }

    pub(super) fn record(&self) -> &[u8] {
        &self.stored
    }

    pub(super) fn state(&self) -> [u64; 3] {
        self.live.ledger.state()
    }
}

fn replay<'a>(
    corpus: &'a Corpus,
    last: Batch,
    snapshot: &[u8],
    mut frames: &[u8],
) -> Check<Session<'a>> {
    let signer = Verifier::restore(registration(corpus), snapshot, &decode_hex(SNAPSHOT)?)
        .map_err(|_| "checkpoint")?;
    let mut live = Session {
        corpus,
        signer,
        ledger: History::new(),
        last: None,
    };
    live.receive(A, &mut frames, 14)?;
    if last == B {
        live.receive(B, &mut frames, 14)?;
    }
    if !frames.is_empty() || live.last != Some(last) {
        return Err("record");
    }
    if live.signer.checkpoint().as_bytes() != snapshot {
        return Err("checkpoint");
    }
    Ok(live)
}

fn check_retry(journal: &mut Journal<'_>, batch: Batch, part: &[u8]) -> Check<()> {
    let before = journal.live.ledger.clone();
    let mut bad = part.to_vec();
    *bad.last_mut().ok_or("fixture")? ^= 1;
    assert_eq!(journal.submit(batch, &bad), Err("signature"));
    assert!(!journal.submit(batch, part)?);
    assert_eq!(journal.live.ledger, before);
    Ok(())
}

#[test]
fn restore_and_retry() -> Check<()> {
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let (a, b) = bytes.split_at(6854);
    let empty = head(None)?;
    assert_eq!(empty.split_at(6).0, b"QGB1\x00\xff");
    assert_eq!(sha3_256(b"QGB1\x00\xff"), empty.split_at(6).1);
    let mut journal = Journal::restore(&corpus, decode(&empty)?, &[])?;
    assert_eq!(journal.state(), START);
    assert!(journal.record().is_empty());
    for (batch, part, expected, len, tag) in [
        (A, a, SECOND, 6955, b"QGB1\x01\xfe"),
        (B, b, THIRD, 17236, b"QGB1\x02\xfd"),
    ] {
        assert!(journal.submit(batch, part)?);
        let saved = journal.record().to_vec();
        let selection = head(Some(batch))?;
        assert_eq!(saved.len(), len);
        assert_eq!(saved.split_at(6).0, tag);
        assert_eq!(sha3_256(&saved), selection.split_at(6).1);
        assert_eq!(saved.split_at(101).1, bytes.split_at(len - 101).0);
        journal = Journal::restore(&corpus, decode(&selection)?, &saved)?;
        assert_eq!(journal.state(), expected);
        assert_eq!(journal.live.signer.status().3, 14);
        check_retry(&mut journal, batch, part)?;
        assert_eq!(journal.record(), saved);
    }
    assert_eq!(journal.submit(A, a), Err("batch order"));
    assert_eq!(journal.state(), THIRD);
    Ok(())
}

#[test]
fn corrupt_record() -> Check<()> {
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let (a, b) = bytes.split_at(6854);
    let mut journal = Journal::restore(&corpus, None, &[])?;
    for last in [None, Some(A), Some(B)] {
        let selection = head(last)?;
        assert_eq!(decode(&selection), Ok(last));
        for end in 0..38 {
            assert_eq!(decode(selection.split_at(end).0), Err("head"));
            for bit in 0..8 {
                let mut bad = selection;
                *bad.get_mut(end).ok_or("fixture")? ^= 1 << bit;
                assert_eq!(decode(&bad), Err("head"));
            }
        }
        let mut extra = selection.to_vec();
        extra.push(0);
        assert_eq!(decode(&extra), Err("head"));
        if let Some(batch) = last {
            assert!(journal.submit(batch, if batch == A { a } else { b })?);
        }
        let saved = journal.record();
        let reject = |which, data: &[u8]| {
            assert_eq!(Journal::restore(&corpus, which, data).err(), Some("record"));
        };
        for other in [None, Some(A), Some(B)] {
            if last != other {
                reject(other, saved);
            }
        }
        let mut long = saved.to_vec();
        long.push(0);
        reject(last, &long);
        for pos in [0, 4, 5, 6, 100, 101, 218, 6954, 6955, 13809, 17235] {
            if pos < saved.len() {
                reject(last, saved.split_at(pos).0);
                let mut bad = saved.to_vec();
                *bad.get_mut(pos).ok_or("fixture")? ^= 1;
                reject(last, &bad);
            }
        }
    }
    let mut wrong = Corpus::load()?;
    *wrong.der.last_mut().ok_or("fixture")? ^= 1;
    assert_eq!(
        Journal::restore(&wrong, Some(B), journal.record()).err(),
        Some("checkpoint")
    );
    Ok(())
}

#[test]
fn batch_failures() -> Check<()> {
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let (a, b) = bytes.split_at(6854);
    let mut journal = Journal::restore(&corpus, None, &[])?;
    assert_eq!(journal.submit(B, b), Err("batch order"));
    let lengths = |journal: &mut Journal<'_>, batch, part: &[u8]| {
        let before = journal.record().to_vec();
        let state = journal.state();
        let mut long = part.to_vec();
        long.push(0);
        for bad in [&[][..], part.split_at(part.len() - 1).0, &long] {
            assert_eq!(journal.submit(batch, bad), Err("length"));
            assert_eq!(journal.record(), before);
            assert_eq!(journal.state(), state);
        }
    };
    lengths(&mut journal, A, a);
    assert!(journal.submit(A, a)?);
    lengths(&mut journal, B, b);
    let before = journal.record().to_vec();
    let snapshot = before.split_at(6).1.split_at(95).0;
    // Exercise both batches and the registration below the outer digest.
    let mut wrong_time = snapshot.to_vec();
    *wrong_time.get_mut(93).ok_or("fixture")? ^= 1;
    assert_eq!(
        replay(&corpus, B, &wrong_time, &bytes).err(),
        Some("checkpoint")
    );
    assert_eq!(replay(&corpus, A, snapshot, &bytes).err(), Some("record"));
    let mut bad_signature = bytes.clone();
    *bad_signature.get_mut(6853).ok_or("fixture")? ^= 1;
    assert_eq!(
        replay(&corpus, B, snapshot, &bad_signature).err(),
        Some("signature")
    );
    *bad_signature.get_mut(6853).ok_or("fixture")? ^= 1;
    *bad_signature.last_mut().ok_or("fixture")? ^= 1;
    for (bad, reason) in [
        (bad_signature, "signature"),
        (stream(&corpus, &[0, 1, 0, 2, 3])?, "account"),
        (stream(&corpus, &[0, 1, 0, 2, 0])?, "sequence"),
    ] {
        assert_eq!(replay(&corpus, B, snapshot, &bad).err(), Some(reason));
        assert_eq!(journal.submit(B, bad.split_at(6854).1), Err(reason));
        assert_eq!(journal.state(), SECOND);
        assert_eq!(journal.record(), before);
    }
    assert!(journal.submit(B, b)?);
    assert_eq!(journal.state(), THIRD);
    Ok(())
}
