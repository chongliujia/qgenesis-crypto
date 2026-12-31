//! H94. Three synthetic transfers, one key rotation, independent ordered receipts.

extern crate std;

use super::{
    decode_hex,
    history_vectors::{Corpus, PIN},
    ledger::Body,
    transfer_history::{History, Outcome, Reject},
    transfer_signatures::{CONTEXT, samples, transfer},
};
use crate::{
    poly::MlDsa::Dsa65,
    sha3::sha3_256,
    verification::{
        Action, Error as Policy, Scheme, State,
        pin::{Pin, tests::ML_PINS},
        registry::{Registration, Replacement, Verifier, archive, receipt},
    },
};
use Outcome::{Applied, Duplicate};
use std::vec::Vec;

type Check<T = ()> = Result<T, &'static str>;
type Delivery<'a> = (&'a Body, &'a [u8; 3309]);
type Seal = [u8; 32];

const ML: Scheme = Scheme::Ml(Dsa65);
const FIRST: [u64; 3] = [750, 1550, 8];
const SECOND: [u64; 3] = [500, 1800, 9];
const THIRD: [u64; 3] = [0, 2300, 10];
const INITIAL: usize = 95 + 114 + 3309;
const LATER: usize = 127 + 114 + 3309;
pub(super) const PREFIX: usize = INITIAL + LATER;
pub(super) const TOTAL: usize = PREFIX + LATER;

// H94.4. OpenSSL over manually assembled snapshots and frozen public samples.
const ARCHIVE: &str = "d19499867ccf821a7634002d4f62d8e1173730c3caebed97c1fd967295f6ebbd";

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Failure {
    Length,
    Archive(archive::Error),
    Receipt(receipt::Error),
    Business(Reject),
    DuplicateEntry,
}

pub(super) struct Fixture {
    original: [u8; 1974],
    original_pin: Seal,
    signature: [u8; 3309],
    corpus: Corpus,
    seals: [Seal; 3],
}

impl Fixture {
    pub(super) fn load() -> Check<Self> {
        let [a, _] = samples::<1952, 3309>(1, "ML-DSA-65")?;
        let mut original = [0; 1974];
        ML.encode_spki(&a.key, &mut original).ok_or("A SPKI")?;
        let corpus = Corpus::load()?;
        assert_eq!(corpus.item(0)?.0, &transfer());
        Ok(Self {
            original,
            original_pin: decode_hex(ML_PINS[0])?,
            signature: a.signature,
            corpus,
            seals: [
                decode_hex("08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606")?,
                decode_hex("7b670f882d277edfc9ecd8e5bc0eecf8c3bc25fd7ca26ef533a7d9a1cfa4bf80")?,
                decode_hex("52ae2088e86fab57cfe36bf6d675ceeb29d57f887173fcd425c2e756b3ab131d")?,
            ],
        })
    }

    pub(super) fn current(&self, index: usize) -> Check<Delivery<'_>> {
        self.corpus.item(index)
    }

    fn first(&self) -> Check<Delivery<'_>> {
        Ok((self.current(0)?.0, &self.signature))
    }

    pub(super) fn registration(&self, revision: u64) -> Registration<'_> {
        Registration {
            identity: b"node-A",
            purpose: CONTEXT,
            scheme: ML,
            revision,
            pin: Pin {
                generation: 5,
                valid: 20..40,
                digest: PIN,
            },
            der: &self.corpus.der,
        }
    }

    fn initial(&self) -> Registration<'_> {
        Registration {
            pin: Pin {
                generation: 4,
                valid: 10..30,
                digest: self.original_pin,
            },
            der: &self.original,
            ..self.registration(7)
        }
    }

    fn rotate_after_first(&self) -> Check<Journal<'_>> {
        let mut journal = Journal {
            live: Verifier::new(self.initial()).map_err(|_| "register A")?,
            ledger: History::new(),
            bytes: Vec::with_capacity(TOTAL),
            seals: Vec::with_capacity(3),
        };
        assert_eq!(journal.submit(14, self.first()?), Ok(Applied(FIRST)));
        let Registration { pin, der, .. } = self.registration(8);
        assert_eq!(
            journal.live.rotate(20, 7, 8, 4, Replacement { pin, der }),
            Ok(())
        );
        Ok(journal)
    }

    fn committed(&self) -> Check<Journal<'_>> {
        let mut journal = self.rotate_after_first()?;
        assert_eq!(journal.submit(21, self.current(1)?), Ok(Applied(SECOND)));
        assert_eq!(journal.submit(22, self.current(2)?), Ok(Applied(THIRD)));
        assert_eq!(journal.seals, self.seals);
        assert_eq!(journal.bytes.len(), 10618);
        assert_eq!(sha3_256(&journal.bytes), decode_hex(ARCHIVE)?);
        Ok(journal)
    }

    pub(super) fn archive(&self) -> Check<Vec<u8>> {
        Ok(self.committed()?.bytes)
    }

    pub(super) fn restore_prefix(&self, bytes: &[u8]) -> Result<History, Failure> {
        self.replay(bytes, &self.seals[..2])
    }

    pub(super) fn restore(&self, bytes: &[u8]) -> Result<History, Failure> {
        self.replay(bytes, &self.seals)
    }

    // The protected list chooses the layout. Never infer its length from the archive.
    fn replay(&self, bytes: &[u8], seals: &[Seal]) -> Result<History, Failure> {
        let first = |seal| archive::Entry {
            registration: self.initial(),
            retired: 0,
            message_bytes: 114,
            seal,
        };
        let later = |seal| archive::Entry {
            registration: self.registration(8),
            retired: 1,
            message_bytes: 114,
            seal,
        };
        let (entries, budget): (&[_], _) = match *seals {
            [a, b] => (&[first(a), later(b)], PREFIX),
            [a, b, c] => (&[first(a), later(b), later(c)], TOTAL),
            _ => return Err(Failure::Length),
        };
        let plan = archive::Plan::new(entries, 3, budget).map_err(Failure::Archive)?;
        if plan.bytes() != budget || bytes.len() != budget {
            return Err(Failure::Length);
        }
        let checked = plan.verify(bytes).map_err(|error| match error {
            archive::Error::Receipt(_, reason) => Failure::Receipt(reason),
            other => Failure::Archive(other),
        })?;
        let mut ledger = History::new();
        for &message in checked.messages() {
            let body = message.try_into().map_err(|_| Failure::Length)?;
            if let Duplicate(_) = ledger.apply_verified(body).map_err(Failure::Business)? {
                return Err(Failure::DuplicateEntry);
            }
        }
        Ok(ledger)
    }
}

struct Journal<'a> {
    live: Verifier<'a>,
    ledger: History,
    bytes: Vec<u8>,
    seals: Vec<Seal>,
}

impl Journal<'_> {
    fn submit(&mut self, now: u64, (body, signature): Delivery<'_>) -> Result<Outcome, Failure> {
        let record = self
            .live
            .verify_recorded(now, CONTEXT, body, signature)
            .map_err(Failure::Receipt)?;
        let checked = record.message().try_into().map_err(|_| Failure::Length)?;
        let outcome = self
            .ledger
            .apply_verified(checked)
            .map_err(Failure::Business)?;
        // History has only three slots. Retries never replace the original signer.
        if let Applied(_) = outcome {
            self.bytes.extend_from_slice(record.snapshot().as_bytes());
            self.bytes.extend_from_slice(checked);
            self.bytes.extend_from_slice(signature);
            self.seals.push(record.seal());
        }
        Ok(outcome)
    }
}

fn denied(error: Policy) -> Result<Outcome, Failure> {
    Err(Failure::Receipt(receipt::Error::Verification(error)))
}

#[test]
fn three_commits_across_rotation() -> Check {
    let fixture = Fixture::load()?;
    let mut journal = fixture.committed()?;
    assert_eq!(journal.ledger.state(), THIRD);
    assert_eq!(journal.live.change(23, 8, 9, 5, Action::Revoke), Ok(()));
    let before = journal.live.checkpoint();
    let rebuilt = fixture
        .restore(&journal.bytes)
        .map_err(|_| "restore three")?;
    // Equality includes every original body and its balance after the first posting.
    assert_eq!(rebuilt, journal.ledger);
    assert_eq!(journal.live.checkpoint().as_bytes(), before.as_bytes());
    assert!(matches!(journal.live.status(), (9, 5, State::Revoked, 23)));
    assert_eq!(
        journal.submit(24, fixture.current(0)?),
        denied(Policy::Revoked)
    );
    assert_eq!(
        journal.submit(23, fixture.current(1)?),
        denied(Policy::ClockRollback)
    );
    assert!(matches!(journal.live.status(), (9, 5, State::Revoked, 24)));
    assert_eq!(journal.ledger, rebuilt);
    assert_eq!(journal.seals, fixture.seals);
    assert_eq!(sha3_256(&journal.bytes), decode_hex(ARCHIVE)?);
    Ok(())
}

#[test]
fn current_authority_precedes_retry_lookup() -> Check {
    let fixture = Fixture::load()?;
    let mut journal = fixture.committed()?;
    let original = fixture
        .restore(&journal.bytes)
        .map_err(|_| "restore ledger")?;
    // At 23 A is still inside its original window, but only C is current.
    assert_eq!(
        journal.submit(23, fixture.first()?),
        denied(Policy::InvalidSignature)
    );
    assert_eq!(
        journal.submit(22, fixture.current(0)?),
        denied(Policy::ClockRollback)
    );
    assert_eq!(
        journal.submit(23, fixture.current(3)?),
        Err(Failure::Business(Reject::Conflict))
    );
    for (index, after) in [FIRST, SECOND, THIRD].into_iter().enumerate() {
        assert_eq!(
            journal.submit(24, fixture.current(index)?),
            Ok(Duplicate(after))
        );
        assert_eq!(journal.ledger, original);
    }
    assert_eq!(
        journal.submit(40, fixture.current(0)?),
        denied(Policy::Expired)
    );
    assert_eq!(journal.ledger, original);
    assert_eq!(journal.seals, fixture.seals);
    assert_eq!(sha3_256(&journal.bytes), decode_hex(ARCHIVE)?);
    Ok(())
}

#[test]
fn recovery_requires_exact_history() -> Check {
    let fixture = Fixture::load()?;
    let mut bytes = fixture.archive()?;
    let (prefix, _) = bytes.split_at(PREFIX);
    let pair = fixture.restore_prefix(prefix).map_err(|_| "restore two")?;
    assert_eq!(pair.state(), SECOND);
    assert_eq!(fixture.restore_prefix(&bytes), Err(Failure::Length));
    for len in 0..TOTAL {
        let shorter = bytes.split_at(len).0;
        assert_eq!(fixture.restore(shorter), Err(Failure::Length));
        if len < PREFIX {
            assert_eq!(fixture.restore_prefix(shorter), Err(Failure::Length));
        }
    }
    bytes.push(0);
    assert_eq!(fixture.restore(&bytes), Err(Failure::Length));
    assert_eq!(bytes.pop(), Some(0));

    // Start of each snapshot, body and signature, plus the last signature byte.
    for (start, header) in [(0, 95), (INITIAL, 127), (PREFIX, 127)] {
        for offset in [0, header, header + 114, header + 114 + 3309 - 1] {
            let index = start + offset;
            *bytes.get_mut(index).ok_or("fixture byte")? ^= 1;
            assert_eq!(
                fixture.restore(&bytes),
                Err(Failure::Receipt(receipt::Error::Seal))
            );
            *bytes.get_mut(index).ok_or("fixture byte")? ^= 1;
        }
    }
    assert_eq!(
        fixture.restore(&bytes).map_err(|_| "intact")?.state(),
        THIRD
    );
    Ok(())
}

#[test]
fn valid_receipts_still_obey_ledger_order() -> Check {
    let fixture = Fixture::load()?;
    let mut bytes = fixture.archive()?;
    let [a, b, c] = fixture.seals;
    let (_, later) = bytes.split_at_mut(INITIAL);
    later.rotate_left(LATER);
    assert_eq!(
        fixture.restore(&bytes),
        Err(Failure::Receipt(receipt::Error::Seal))
    );
    // Swap the trusted references as well, so first and third both pass recheck.
    assert_eq!(
        fixture.replay(&bytes, &[a, c, b]),
        Err(Failure::Business(Reject::Gap))
    );

    let (_, later) = bytes.split_at_mut(INITIAL);
    let (third, second) = later.split_at_mut(LATER);
    third.copy_from_slice(second);
    assert_eq!(
        fixture.restore(&bytes),
        Err(Failure::Receipt(receipt::Error::Seal))
    );
    assert_eq!(
        fixture.replay(&bytes, &[a, b, b]),
        Err(Failure::DuplicateEntry)
    );
    Ok(())
}
