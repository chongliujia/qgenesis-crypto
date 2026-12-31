//! H75. Signed retries keep the original receipt even after later transfers.

extern crate std;

#[path = "transfer_history/fragmented.rs"]
mod fragmented;
#[path = "transfer_history/session.rs"]
mod session;

use super::{
    decode_hex,
    history_vectors::{Corpus, ORDER, PIN},
    signed_stream::{read_frame, write_frame},
    transfer_history::{History, Outcome, Reject},
    transfer_signatures::{CONTEXT, transfer},
};
use crate::{
    poly::MlDsa::Dsa65,
    sha3::sha3_256,
    verification::{Error, KeySlot, Scheme, pin::Pin},
};
use Outcome::{Applied, Duplicate};
use std::{
    io::{self, Read, Write},
    vec::Vec,
};

const START: [u64; 3] = [2000, 300, 7];
const FIRST: [u64; 3] = [750, 1550, 8];
const SECOND: [u64; 3] = [500, 1800, 9];
const THIRD: [u64; 3] = [0, 2300, 10];
const FRAME: usize = 4 + 114 + 3309;
// H75.3. OpenSSL digests of independently framed public samples.
const COMMITTED: &str = "10f5ab939003e69681710dee2b9de26ae163834732b48ff5c7e18664739ccc05";
const REPEATED: &str = "ecd3b64cc13d3aa4b26f8396b373c8121dd567c5e430ecb4fd7dcaaf8c24ffbe";
const REORDERED: &str = "3cd8c69214da10c0e536fa84a95537b0c8244b7e971d297cc141de9218a1f943";
const OVERDRAWN: &str = "39182f0adcd6312f61c431bf3508951151d7864d178c393826183ac822093c82";
const CORRUPTED: &str = "e79aeff96cb5c7db28d0f48773168a7362cfc0c4a1eab665650913d7171951c3";

#[derive(Debug, Eq, PartialEq)]
enum Failure {
    Size,
    Commitment,
    Frame,
    Verification(Error),
    Business(Reject),
    RepeatedEntry,
}

fn stream(corpus: &Corpus, indices: &[usize]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    for &index in indices {
        let (body, signature) = corpus.item(index)?;
        write_frame(&mut out, body, signature).map_err(|_| "could not frame fixture")?;
    }
    Ok(out)
}

fn slot(der: &[u8]) -> Result<KeySlot<'_>, Failure> {
    let pin = Pin {
        generation: 4,
        valid: 10..30,
        digest: PIN,
    };
    KeySlot::from_spki(Scheme::Ml(Dsa65), CONTEXT, pin, der).map_err(Failure::Verification)
}

fn deliver(
    reader: &mut &[u8],
    signer: &mut KeySlot<'_>,
    history: &mut History,
) -> Result<Outcome, Failure> {
    let mut body = [0; 114];
    let mut signature = [0; 3309];
    if !read_frame(reader, &mut body, &mut signature).map_err(|_| Failure::Frame)? {
        return Err(Failure::Frame);
    }
    let verified = signer
        .verify(14, CONTEXT, &body, &signature)
        .map_err(Failure::Verification)?;
    let message = verified.message().try_into().map_err(|_| Failure::Frame)?;
    history.apply_verified(message).map_err(Failure::Business)
}

fn restore(mut bytes: &[u8], digest: &[u8; 32], der: &[u8]) -> Result<History, Failure> {
    if bytes.len() != 3 * FRAME {
        return Err(Failure::Size);
    }
    if sha3_256(bytes) != *digest {
        return Err(Failure::Commitment);
    }
    let mut signer = slot(der)?;
    let mut rebuilt = History::new();
    for _ in 0..3 {
        if let Duplicate(_) = deliver(&mut bytes, &mut signer, &mut rebuilt)? {
            return Err(Failure::RepeatedEntry);
        }
    }
    if !bytes.is_empty() {
        return Err(Failure::Size);
    }
    Ok(rebuilt)
}

#[test]
fn five_frames_keep_old_receipts() -> Result<(), &'static str> {
    let corpus = Corpus::load()?;
    let mut signer = slot(&corpus.der).map_err(|_| "fixture SPKI")?;
    let mut history = History::new();
    assert_eq!(history.state(), START);
    assert_eq!(ORDER, [0, 1, 0, 2, 1]);
    let stream = stream(&corpus, &ORDER)?;
    let mut reader = stream.as_slice();
    for (receipt, live) in [
        (Applied(FIRST), FIRST),
        (Applied(SECOND), SECOND),
        (Duplicate(FIRST), SECOND),
        (Applied(THIRD), THIRD),
        (Duplicate(SECOND), THIRD),
    ] {
        assert_eq!(deliver(&mut reader, &mut signer, &mut history), Ok(receipt));
        assert_eq!(history.state(), live);
    }
    assert!(reader.is_empty());
    Ok(())
}

// QG101. A finite, public I76 transcript only. Check total length (including
// the one-byte EOF probe) before any frame. Drop every local result on error.
fn offline(corpus: &Corpus, input: impl Read) -> Result<&'static str, &'static str> {
    const LEN: usize = 5 * FRAME;
    let mut bytes = Vec::with_capacity(LEN + 1);
    input
        .take(17_136)
        .read_to_end(&mut bytes)
        .map_err(|_| "transfer input failed")?;
    if bytes.len() != LEN {
        return Ok("length");
    }

    let mut signer = slot(&corpus.der).map_err(|_| "fixture SPKI")?;
    let mut history = History::new();
    let expected = [
        (0, Applied(FIRST), FIRST),
        (1, Applied(SECOND), SECOND),
        (0, Duplicate(FIRST), SECOND),
        (2, Applied(THIRD), THIRD),
        (1, Duplicate(SECOND), THIRD),
    ];
    for (frame, (index, receipt, live)) in bytes.as_chunks::<FRAME>().0.iter().zip(expected) {
        let mut reader = frame.as_slice();
        // Verify even retries before checking exact bytes and receipt order.
        let outcome = match deliver(&mut reader, &mut signer, &mut history) {
            Ok(outcome) => outcome,
            Err(Failure::Frame) => return Ok("frame"),
            Err(Failure::Verification(Error::InvalidSignature)) => return Ok("signature"),
            Err(Failure::Business(_)) => return Ok("account"),
            Err(_) => return Err("unexpected transfer verification failure"),
        };
        let (body, signature) = corpus.item(index)?;
        if !reader.is_empty()
            || &frame[4..118] != body
            || &frame[118..] != signature
            || outcome != receipt
            || history.state() != live
        {
            return Ok("sequence");
        }
    }
    Ok("ok")
}

#[test]
fn offline_five_frames() -> Result<(), &'static str> {
    struct FailedEof;
    impl Read for FailedEof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("probe failed"))
        }
    }

    let corpus = Corpus::load()?;
    let mut bytes = stream(&corpus, &ORDER)?;
    let check = |input: &[u8]| offline(&corpus, input);
    assert_eq!(bytes.len(), 17_135);
    assert_eq!(check(&bytes)?, "ok");
    assert_eq!(
        offline(&corpus, bytes.as_slice().chain(FailedEof)),
        Err("transfer input failed")
    );
    for end in [0, 3, 4 * FRAME, 17_134] {
        assert_eq!(check(bytes.split_at(end).0)?, "length");
    }
    for (offset, reason) in [
        (4 * FRAME + 3, "frame"),
        (4 + 98, "signature"),
        (2 * FRAME + 118, "signature"),
        (17_134, "signature"),
    ] {
        *bytes.get_mut(offset).ok_or("missing byte")? ^= 1;
        assert_eq!(check(&bytes)?, reason);
        *bytes.get_mut(offset).ok_or("missing byte")? ^= 1;
    }
    assert_eq!(check(&stream(&corpus, &[1, 0, 0, 2, 1])?)?, "account");
    assert_eq!(check(&stream(&corpus, &[0, 1, 0, 2, 0])?)?, "sequence");
    *bytes.first_mut().ok_or("missing header")? ^= 1;
    bytes.extend_from_slice(&[0, 1]);
    let mut trailing = bytes.as_slice();
    assert_eq!(offline(&corpus, &mut trailing)?, "length");
    assert_eq!(trailing, &[1]);

    if let Some(mode) = std::env::var_os("QGENESIS_OFFLINE_REPLAY") {
        if mode != "transfer" {
            return Err("invalid transfer replay mode");
        }
        let result = offline(&corpus, io::stdin().lock())?;
        writeln!(io::stderr().lock(), "QG101 transfer {result}")
            .map_err(|_| "transfer report failed")?;
    }
    Ok(())
}

#[test]
fn valid_signatures_can_conflict() -> Result<(), &'static str> {
    let corpus = Corpus::load()?;
    let mut signer = slot(&corpus.der).map_err(|_| "fixture SPKI")?;
    let mut history = History::new();
    let mut send = |h: &mut History, mut data: &[u8]| deliver(&mut data, &mut signer, h);

    let first = stream(&corpus, &[0])?;
    let conflict = stream(&corpus, &[3])?;
    assert_eq!(send(&mut history, &first), Ok(Applied(FIRST)));
    let mut original = History::new();
    assert_eq!(send(&mut original, &first), Ok(Applied(FIRST)));

    // A changed amount with the original signature must fail before lookup.
    let mut altered = stream(&corpus, &[0])?;
    *altered.get_mut(4 + 98).ok_or("amount")? ^= 1;
    assert_eq!(
        send(&mut history, &altered),
        Err(Failure::Verification(Error::InvalidSignature))
    );
    assert_eq!(history, original);
    for len in [0, 1, 4, 118, FRAME - 1] {
        let prefix = first.split_at(len).0;
        assert_eq!(send(&mut history, prefix), Err(Failure::Frame));
        assert_eq!(history, original);
    }

    for (index, reason) in [
        (3, Reject::Conflict),
        (2, Reject::Gap),
        (4, Reject::Funds),
        (5, Reject::Zero),
        (6, Reject::Routing),
    ] {
        // Every rejection here must come from the ledger after successful verification.
        assert_eq!(
            send(&mut history, &stream(&corpus, &[index])?),
            Err(Failure::Business(reason))
        );
        assert_eq!(history, original);
    }
    assert_eq!(
        send(&mut history, &stream(&corpus, &[1])?),
        Ok(Applied(SECOND))
    );

    // In the other order the 1251 transfer legitimately wins sequence 7.
    let mut reverse = History::new();
    let after = [749, 1551, 8];
    assert_eq!(send(&mut reverse, &conflict), Ok(Applied(after)));
    assert_eq!(
        send(&mut reverse, &first),
        Err(Failure::Business(Reject::Conflict))
    );
    assert_eq!(send(&mut reverse, &conflict), Ok(Duplicate(after)));
    assert_eq!(reverse.state(), after);
    Ok(())
}

#[test]
fn recovery_requires_exact_commitment() -> Result<(), &'static str> {
    let corpus = Corpus::load()?;
    let mut bytes = stream(&corpus, &[0, 1, 2])?;
    let anchor = decode_hex(COMMITTED)?;
    let der = &corpus.der;
    let mut rebuilt = restore(&bytes, &anchor, der).map_err(|_| "rebuild")?;
    let mut signer = slot(der).map_err(|_| "fixture SPKI")?;
    let mut retry = bytes.as_slice();
    for receipt in [FIRST, SECOND, THIRD] {
        assert_eq!(
            deliver(&mut retry, &mut signer, &mut rebuilt),
            Ok(Duplicate(receipt))
        );
        assert_eq!(rebuilt.state(), THIRD);
    }

    let mut wrong = *der;
    wrong[100] ^= 1;
    assert_eq!(
        restore(&bytes, &anchor, &wrong),
        Err(Failure::Verification(Error::PublicKey))
    );
    assert_eq!(
        restore(bytes.split_at(2 * FRAME).0, &anchor, der),
        Err(Failure::Size)
    );
    assert_eq!(
        restore(bytes.split_at(3 * FRAME - 1).0, &anchor, der),
        Err(Failure::Size)
    );
    bytes.push(0);
    assert_eq!(restore(&bytes, &anchor, der), Err(Failure::Size));
    assert_eq!(bytes.pop(), Some(0));

    for (order, hash, failure) in [
        ([0, 0, 2], REPEATED, Failure::RepeatedEntry),
        ([0, 2, 1], REORDERED, Failure::Business(Reject::Gap)),
        ([3, 1, 2], OVERDRAWN, Failure::Business(Reject::Funds)),
    ] {
        let other = stream(&corpus, &order)?;
        assert_eq!(restore(&other, &anchor, der), Err(Failure::Commitment));
        assert_eq!(restore(&other, &decode_hex(hash)?, der), Err(failure));
    }
    *bytes.last_mut().ok_or("last signature")? ^= 1;
    assert_eq!(restore(&bytes, &anchor, der), Err(Failure::Commitment));
    assert_eq!(
        restore(&bytes, &decode_hex(CORRUPTED)?, der),
        Err(Failure::Verification(Error::InvalidSignature))
    );
    Ok(())
}

#[test]
fn capacity_never_evicts_receipts() -> Result<(), &'static str> {
    // Isolate the business rule with unsigned public inputs. Leave enough funds
    // for a fourth transfer, so an exhausted balance cannot explain the refusal.
    let payment = |sequence: u64| {
        let mut body = transfer();
        body[98..106].copy_from_slice(&1_u64.to_le_bytes());
        body[106..].copy_from_slice(&sequence.to_le_bytes());
        body
    };
    let mut history = History::new();
    for index in 0..98 {
        let mut body = payment(7);
        *body.get_mut(index).ok_or("route")? ^= 1;
        assert_eq!(history.apply_verified(&body), Err(Reject::Routing));
    }
    assert_eq!(history.apply_verified(&payment(6)), Err(Reject::Stale));
    assert_eq!(history.apply_verified(&payment(u64::MAX)), Err(Reject::Gap));
    assert_eq!(history, History::new());

    let receipts = [
        (7, [1999, 301, 8]),
        (8, [1998, 302, 9]),
        (9, [1997, 303, 10]),
    ];
    for (sequence, receipt) in receipts {
        assert_eq!(
            history.apply_verified(&payment(sequence)),
            Ok(Applied(receipt))
        );
    }
    assert_eq!(history.apply_verified(&payment(10)), Err(Reject::Full));
    assert_eq!(history.apply_verified(&transfer()), Err(Reject::Conflict));
    for (sequence, receipt) in receipts {
        assert_eq!(
            history.apply_verified(&payment(sequence)),
            Ok(Duplicate(receipt))
        );
        assert_eq!(history.state(), [1997, 303, 10]);
    }
    Ok(())
}
