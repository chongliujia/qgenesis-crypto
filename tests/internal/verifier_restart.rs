//! V92. Reopen the verifier before accepting the immutable public copy.

extern crate std;

mod process;

use super::{
    decode_hex,
    transfer_signatures::{CONTEXT, Sample, samples, transfer},
};
use crate::{
    poly::MlDsa::Dsa65,
    verification::{
        Action::{Resume, Revoke, Suspend},
        Error, Scheme,
        pin::{Pin, tests::ML_PINS},
        registry::{Registration, Replacement, Verifier, checkpoint},
    },
};
use process::{Store, Trust};
use std::{
    fs::File,
    io::{self, Read},
    vec::Vec,
};

const ACCEPT: i32 = 71;
const REVISION: i32 = 72;
const SUSPENDED: i32 = 73;
const REVOKED: i32 = 74;
const CLOCK: i32 = 75;
const SEAL: i32 = 76;
const ML: Scheme = Scheme::Ml(Dsa65);

fn unexpected(error: impl core::fmt::Debug) -> io::Error {
    io::Error::other(std::format!("unexpected verification result: {error:?}"))
}

struct Fixture {
    digest: [u8; 32],
    der: [u8; 1974],
    signature: [u8; 3309],
}

impl Fixture {
    fn load() -> io::Result<[Self; 2]> {
        let [a, b] = samples(1, "ML-DSA-65").map_err(unexpected)?;
        let [first, second] = ML_PINS;
        let fixture = |sample: Sample<1952, 3309>, hex| -> io::Result<Self> {
            let mut der = [0; 1974];
            assert_eq!(ML.encode_spki(&sample.key, &mut der), Some(()));
            Ok(Self {
                digest: decode_hex(hex).map_err(unexpected)?,
                der,
                signature: sample.signature,
            })
        };
        Ok([fixture(a, first)?, fixture(b, second)?])
    }

    fn pin(&self, generation: u64) -> Pin {
        Pin {
            generation,
            valid: 10..50,
            digest: self.digest,
        }
    }

    fn replacement(&self, generation: u64) -> Replacement<'_> {
        Replacement {
            pin: self.pin(generation),
            der: &self.der,
        }
    }

    fn config(&self, revision: u64, generation: u64) -> Registration<'_> {
        Registration {
            identity: b"desk-7",
            purpose: CONTEXT,
            scheme: ML,
            revision,
            pin: self.pin(generation),
            der: &self.der,
        }
    }
}

impl Trust {
    fn open<'a>(&self, [a, b]: &'a [Fixture; 2]) -> io::Result<Option<Verifier<'a>>> {
        let [revision, generation, _] = self.fields.map(u64::from);
        let fixture = match generation {
            4 => a,
            5 => b,
            _ => return Err(io::Error::other("unknown key generation")),
        };
        let mut bytes = Vec::new();
        File::open("record")?.take(847).read_to_end(&mut bytes)?;
        let config = fixture.config(revision, generation);
        match Verifier::restore(config, &bytes, &self.seal) {
            Ok(verifier) => Ok(Some(verifier)),
            Err(checkpoint::Error::Seal) => Ok(None),
            Err(other) => Err(unexpected(other)),
        }
    }
}

fn deliver() -> io::Result<i32> {
    let fixtures = Fixture::load()?;
    let [a, b] = &fixtures;
    let first = Trust::receive()?;
    let Some(mut verifier) = first.open(&fixtures)? else {
        return Ok(SEAL);
    };
    let [revision, generation, now] = first.fields.map(u64::from);
    if (revision, generation) == (12, 5) {
        // A fresh process must retain the retirement record for key A.
        assert_eq!(
            verifier.rotate(now, 12, 13, 5, a.replacement(6)),
            Err(Error::Retired)
        );
    }
    let key = if generation == 4 { a } else { b };
    let mut document = match verifier.begin_document(now, CONTEXT, &key.signature, 114, 114) {
        Ok(doc) => doc,
        Err(Error::Suspended) => return Ok(SUSPENDED),
        Err(Error::Revoked) => return Ok(REVOKED),
        Err(Error::ClockRollback) => return Ok(CLOCK),
        Err(other) => return Err(unexpected(other)),
    };
    for part in transfer().chunks(19) {
        document.update(part).map_err(unexpected)?;
    }
    let mut copy = document.finish().map_err(unexpected)?;
    let mut file = File::open("body")?;
    let mut body = [0; 114];
    file.read_exact(&mut body)?;
    assert_eq!(file.read(&mut [0])?, 0);
    for part in body.chunks(17) {
        copy.update(part).map_err(unexpected)?;
    }
    let confirmed = copy.finish().map_err(unexpected)?;

    File::create_new("ready")?;
    let latest = Trust::receive()?;
    let Some(mut current) = latest.open(&fixtures)? else {
        return Ok(SEAL);
    };
    let [_, _, end] = latest.fields;
    match confirmed.accept(&mut current, u64::from(end)) {
        Ok(receipt) => {
            let id = decode_hex::<32>(
                "591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c",
            )
            .map_err(unexpected)?;
            assert_eq!(receipt.digest(), &id);
            assert_eq!(receipt.length(), 114);
            assert_eq!(receipt.generation(), generation);
            Ok(ACCEPT)
        }
        Err(Error::Revision) => Ok(REVISION),
        Err(other) => Err(unexpected(other)),
    }
}

fn publish(store: &Store, current: &Verifier<'_>, fields: [u8; 3]) -> io::Result<Trust> {
    let (revision, generation, _, now) = current.status();
    assert_eq!([revision, generation, now], fields.map(u64::from));
    let record = current.checkpoint();
    store.write(record.as_bytes())?;
    Ok(Trust {
        fields,
        seal: record.seal(),
    })
}

fn corrupt(store: &Store, record: &checkpoint::Snapshot) -> io::Result<()> {
    let mut bytes = record.as_bytes().to_vec();
    *bytes
        .last_mut()
        .ok_or_else(|| io::Error::other("empty snapshot"))? ^= 1;
    store.write(&bytes)
}

#[test]
fn refresh_after_readback() -> io::Result<()> {
    process::worker_entry()?;
    let [a, b] = Fixture::load()?;
    let body = transfer();
    let store = Store::new(&body)?;
    let mut admin = Verifier::new(a.config(7, 4)).map_err(unexpected)?;
    assert_eq!(
        admin
            .verify(10, CONTEXT, &body, &a.signature)
            .map_err(unexpected)?
            .message(),
        body
    );
    let active = publish(&store, &admin, [7, 4, 10])?;
    store.pending(&active)?.resume(&active, ACCEPT)?;
    let worker = store.pending(&active)?;
    corrupt(&store, &admin.checkpoint())?;
    worker.resume(&active, SEAL)?;
    store.write(admin.checkpoint().as_bytes())?;

    let worker = store.pending(&active)?;
    admin.change(11, 7, 8, 4, Suspend).map_err(unexpected)?;
    let paused = publish(&store, &admin, [8, 4, 11])?;
    worker.resume(&paused, REVISION)?;
    store.reject(&paused, SUSPENDED)?;

    admin.change(12, 8, 9, 4, Resume).map_err(unexpected)?;
    let resumed = publish(&store, &admin, [9, 4, 12])?;
    let worker = store.pending(&resumed)?;
    admin.change(13, 9, 10, 4, Suspend).map_err(unexpected)?;
    admin.change(14, 10, 11, 4, Resume).map_err(unexpected)?;
    let same_key = publish(&store, &admin, [11, 4, 14])?;
    worker.resume(&same_key, REVISION)?;

    let worker = store.pending(&same_key)?;
    admin
        .rotate(15, 11, 12, 4, b.replacement(5))
        .map_err(unexpected)?;
    let rotated = publish(&store, &admin, [12, 5, 15])?;
    worker.resume(&rotated, REVISION)?;
    store.pending(&rotated)?.resume(&rotated, ACCEPT)?;
    let old_active = admin.checkpoint();

    let worker = store.pending(&rotated)?;
    admin.change(16, 12, 13, 5, Revoke).map_err(unexpected)?;
    let revoked = publish(&store, &admin, [13, 5, 16])?;
    worker.resume(&revoked, REVISION)?;
    store.reject(&revoked, REVOKED)?;
    let old_revoked = admin.checkpoint();

    // Even a refusal can advance time without a management revision.
    assert_eq!(
        admin.verify(20, CONTEXT, &body, &b.signature).err(),
        Some(Error::Revoked)
    );
    let latest = publish(&store, &admin, [13, 5, 20])?;
    for previous in [old_active, old_revoked] {
        store.write(previous.as_bytes())?;
        store.reject(&latest, SEAL)?;
    }
    corrupt(&store, &admin.checkpoint())?;
    store.reject(&latest, SEAL)?;
    store.write(admin.checkpoint().as_bytes())?;
    store.reject(
        &Trust {
            fields: [13, 5, 19],
            ..latest
        },
        CLOCK,
    )?;
    store.reject(&latest, REVOKED)
}
