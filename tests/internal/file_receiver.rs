//! I82. Receive only the first D80 fixture into an unpublished candidate.

extern crate std;

pub(crate) use super::document_io::Budget;
use super::{
    decode_hex,
    document_io::{Failure, pump},
};
use crate::{
    poly::MlDsa,
    verification::{
        Error, KeySlot, Scheme,
        document::{
            Pending,
            readback::{Confirmed, Readback},
        },
        pin::Pin,
    },
};
use std::io::{self, Read, Write};

const PURPOSE: &[u8] = b"QGX/FILE/v1";
const FIXTURE: &str = include_str!("../vectors/document-signatures.txt");
pub(crate) const SIZE: u64 = 1_048_583;
pub(crate) const ID: [u8; 32] = [
    0xd9, 0x54, 0x2b, 0xce, 0x32, 0x26, 0x28, 0x62, 0x32, 0x49, 0x17, 0x31, 0x9f, 0x77, 0x0b, 0x27,
    0x58, 0x68, 0x06, 0xd3, 0xa7, 0x26, 0x0c, 0xfd, 0x2a, 0x35, 0x15, 0x76, 0x18, 0x20, 0x70, 0xc6,
];
pub(crate) type Problem = Failure<Error>;

pub(crate) struct Fixture {
    der: [u8; 1974],
    pub(crate) signature: [u8; 3309],
}

impl Fixture {
    pub(crate) fn load() -> Result<Self, &'static str> {
        let mut row = FIXTURE
            .lines()
            .next()
            .ok_or("missing file signature")?
            .split(' ');
        if row.next() != Some("ML-DSA-65") || row.next() != Some("message") {
            return Err("unexpected file profile");
        }
        let der = decode_hex(row.next().ok_or("DER")?)?;
        let signature = decode_hex(row.next().ok_or("signature")?)?;
        if row.next().is_some() {
            return Err("extra field");
        }
        Ok(Self { der, signature })
    }

    pub(crate) fn slot(&self) -> Result<KeySlot<'_>, &'static str> {
        let pin = Pin {
            generation: 4,
            valid: 10..30,
            digest: decode_hex("76fb468d2aa578a7f502a3adc0a703526416df681d82d5badf7472246a604552")?,
        };
        KeySlot::from_spki(Scheme::Ml(MlDsa::Dsa65), PURPOSE, pin, &self.der)
            .map_err(|_| "registration")
    }

    // This is a local test-data writer, independent of pump and verification.
    pub(crate) fn write_message(&self, dest: &mut impl Write) -> io::Result<()> {
        let mut block = [[0; 4]; 1024];
        for start in (0..262_144_u32).step_by(1024) {
            for (word, n) in block.iter_mut().zip(start..) {
                *word = n.to_le_bytes();
            }
            dest.write_all(block.as_flattened())?;
        }
        dest.write_all(&[0, 0, 4, 0, 0, 0xe2, 0xff])
    }
}

pub(crate) fn stage<'k>(
    slot: &mut KeySlot<'k>,
    now: u64,
    signature: &[u8],
    source: &mut impl Read,
    dest: &mut impl Write,
    budget: &mut Budget,
) -> Result<Readback<'k>, Problem> {
    let mut doc = slot
        .begin_document(now, PURPOSE, signature, SIZE, SIZE)
        .map_err(Failure::Consumer)?;
    pump(source, dest, SIZE, budget, |bytes| doc.update(bytes))?;
    // A staged file cannot take the direct path for an immutable original.
    doc.finish()
        .map(Pending::readback)
        .map_err(Failure::Consumer)
}

pub(crate) fn check<'k>(
    mut readback: Readback<'k>,
    source: &mut impl Read,
    budget: &mut Budget,
) -> Result<Confirmed<'k>, Problem> {
    pump(source, &mut io::sink(), SIZE, budget, |bytes| {
        readback.update(bytes)
    })?;
    readback.finish().map_err(Failure::Consumer)
}

#[test]
fn exact_two_pass_budget() -> Result<(), &'static str> {
    let f = Fixture::load()?;
    let mut slot = f.slot()?;
    let mut input = std::vec::Vec::new();
    f.write_message(&mut input).map_err(|_| "fixture")?;
    assert_eq!(input.len(), 1_048_583);
    let mut output = std::vec::Vec::new();
    // Each pass takes 257 reads, 257 writes, one final probe and one flush.
    let mut budget = Budget::new(1032);
    let readback = stage(
        &mut slot,
        10,
        &f.signature,
        &mut input.as_slice(),
        &mut output,
        &mut budget,
    )
    .map_err(|_| "receive")?;
    assert_eq!(output, input);
    input.fill(0);
    let confirmed = check(readback, &mut output.as_slice(), &mut budget).map_err(|_| "readback")?;
    let result = confirmed.accept(&mut slot, 29).map_err(|_| "accept")?;
    assert_eq!(result.length(), SIZE);
    assert_eq!(*result.digest(), ID);
    assert_eq!(result.generation(), 4);
    assert!(matches!(
        pump(&mut io::empty(), &mut io::sink(), 0, &mut budget, |_| Ok::<
            (),
            (),
        >(
            ()
        )),
        Err(Failure::Exhausted)
    ));
    Ok(())
}

#[test]
fn failed_pass_is_never_confirmed() -> Result<(), &'static str> {
    let f = Fixture::load()?;
    let mut slot = f.slot()?;
    let mut source = std::vec::Vec::new();
    f.write_message(&mut source).map_err(|_| "fixture")?;
    let mut input = source.as_slice();
    let mut output = std::vec::Vec::new();
    assert!(matches!(
        stage(
            &mut slot,
            10,
            &[],
            &mut input,
            &mut output,
            &mut Budget::new(0)
        ),
        Err(Failure::Consumer(Error::InvalidSignature))
    ));
    assert_eq!(input.len(), source.len());
    assert!(output.is_empty());
    let readback = stage(
        &mut slot,
        11,
        &f.signature,
        &mut input,
        &mut output,
        &mut Budget::new(516),
    )
    .map_err(|_| "stage")?;
    *output.last_mut().ok_or("empty")? ^= 1;
    assert!(matches!(
        check(readback, &mut output.as_slice(), &mut Budget::new(516)),
        Err(Failure::Consumer(Error::SnapshotMismatch))
    ));
    assert_eq!(slot.status().1, 11);
    Ok(())
}

// D102. Only a normal read of zero bytes can establish short input. A
// transport that fails with UnexpectedEof must still fail the test.
struct ReplaySource<R>(R);

impl<R: Read> Read for ReplaySource<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.0.read(bytes) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(io::Error::other(e)),
            result => result,
        }
    }
}

fn replay(fixture: &Fixture, input: impl Read) -> Result<&'static str, &'static str> {
    let mut slot = fixture.slot()?;
    // Allow even single-byte reads, plus the probes, flushes, full
    // 516-call readback and retries for interrupted operations.
    let mut budget = Budget::new(2 * SIZE + 4096);
    let mut candidate = std::vec![0; usize::try_from(SIZE).map_err(|_| "file size")?];
    let mut dest = candidate.as_mut_slice();
    let readback = match stage(
        &mut slot,
        10,
        &fixture.signature,
        &mut ReplaySource(input),
        &mut dest,
        &mut budget,
    ) {
        Ok(pass) => pass,
        Err(Failure::Trailing) => return Ok("length"),
        Err(Failure::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok("length"),
        Err(Failure::Consumer(Error::InvalidSignature)) => return Ok("signature"),
        Err(_) => return Err("document staging failed"),
    };
    assert!(dest.is_empty());
    let confirmed = check(readback, &mut candidate.as_slice(), &mut budget)
        .map_err(|_| "document readback failed")?;
    let receipt = confirmed
        .accept(&mut slot, 29)
        .map_err(|_| "authorization")?;
    assert_eq!(receipt.length(), SIZE);
    assert_eq!(*receipt.digest(), ID);
    assert_eq!(receipt.generation(), 4);
    Ok("ok")
}

#[test]
fn offline_document() -> Result<(), &'static str> {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }

    let fixture = Fixture::load()?;
    let mut body = std::vec::Vec::with_capacity(1_048_585);
    fixture.write_message(&mut body).map_err(|_| "fixture")?;
    assert_eq!(body.len(), 1_048_583);
    assert_eq!(replay(&fixture, body.as_slice())?, "ok");
    assert!(replay(&fixture, Broken).is_err());
    assert_eq!(replay(&fixture, io::empty())?, "length");
    let (_, short) = body.split_last().ok_or("empty file")?;
    assert_eq!(replay(&fixture, short)?, "length");
    *body.last_mut().ok_or("empty file")? ^= 1;
    assert_eq!(replay(&fixture, body.as_slice())?, "signature");
    // End-of-stream validation precedes signature completion.
    body.extend_from_slice(&[1, 2]);
    let mut extra = body.as_slice();
    assert_eq!(replay(&fixture, &mut extra)?, "length");
    assert_eq!(extra, [2]);
    drop(body);

    if let Some(mode) = std::env::var_os("QGENESIS_OFFLINE_REPLAY") {
        if mode != "document" {
            return Err("unexpected offline replay mode");
        }
        let result = replay(&fixture, io::stdin().lock())?;
        writeln!(io::stderr().lock(), "QG102 document {result}").map_err(|_| "report")?;
    }
    Ok(())
}
