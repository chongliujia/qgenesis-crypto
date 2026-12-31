//! H104. One public H75 frame at a time. Only the final EOF permits success.

extern crate std;

use super::{
    Applied, CONTEXT, Corpus, Dsa65, Duplicate, Error, FIRST, FRAME, History, ORDER, PIN, Pin,
    SECOND, START, Scheme, THIRD, stream,
};
use crate::verification::registry::{Registration, Verifier, attached};
use std::io::{self, ErrorKind, Read, Write};

type Check<T> = Result<T, &'static str>;
const CALLS: usize = 17_135 + 1 + 4096;
const BLOCK: usize = 1024;

// Debit every actual read, including interruptions and the final EOF probe.
// Only an ordinary zero-byte return signals EOF, never a transport error.
fn read(input: &mut impl Read, calls: &mut usize, out: &mut [u8]) -> Check<usize> {
    loop {
        *calls = calls.checked_sub(1).ok_or("read budget")?;
        match input.read(out) {
            Ok(n) if n <= out.len() => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            _ => return Err("stream input failed"),
        }
    }
}

fn read_header(input: &mut impl Read, calls: &mut usize) -> Check<Option<[u8; 4]>> {
    let mut header = [0; 4];
    let mut rest = header.as_mut_slice();
    while !rest.is_empty() {
        let n = read(input, calls, rest)?;
        if n == 0 {
            return Ok(None);
        }
        rest = rest.get_mut(n..).ok_or("header count")?;
    }
    Ok(Some(header))
}

fn receive(corpus: &Corpus, mut input: impl Read) -> Check<&'static str> {
    let mut signer = Verifier::new(Registration {
        identity: b"node-A",
        revision: 7,
        purpose: CONTEXT,
        scheme: Scheme::Ml(Dsa65),
        pin: Pin {
            generation: 4,
            valid: 10..30,
            digest: PIN,
        },
        der: &corpus.der,
    })
    .map_err(|_| "fixture SPKI")?;
    let size = signer.attached_len(114).map_err(|_| "payload size")?;
    let expected = u32::try_from(size)
        .map_err(|_| "size overflow")?
        .to_be_bytes();
    let mut workspace = [0; 3423];
    assert_eq!(size, workspace.len());
    assert_eq!(expected, [0, 0, 0x0d, 0x5f]);

    let mut calls = CALLS;
    let mut buffer = [0; BLOCK];
    let mut history = History::new();
    assert_eq!(history.state(), START);
    for (index, receipt, live) in [
        (0, Applied(FIRST), FIRST),
        (1, Applied(SECOND), SECOND),
        (0, Duplicate(FIRST), SECOND),
        (2, Applied(THIRD), THIRD),
        (1, Duplicate(SECOND), THIRD),
    ] {
        let Some(header) = read_header(&mut input, &mut calls)? else {
            return Ok("length");
        };
        if header != expected {
            return Ok("frame");
        }

        // Request only bytes still missing in this payload. The next header
        // must stay in the stream until the current receipt has been checked.
        let mut packet = signer
            .begin_attached(14, CONTEXT, 114, &mut workspace)
            .map_err(|_| "start payload")?;
        loop {
            let left = packet.remaining().map_err(|_| "aborted payload")?;
            if left == 0 {
                break;
            }
            let room = buffer.get_mut(..left.min(BLOCK)).ok_or("payload count")?;
            let n = read(&mut input, &mut calls, room)?;
            if n == 0 {
                return Ok("length");
            }
            packet
                .update(room.get(..n).ok_or("fragment count")?)
                .map_err(|_| "payload update")?;
        }
        let record = match packet.finish(&mut signer, 14) {
            Ok(record) => record,
            Err(attached::Error::Verification(Error::InvalidSignature)) => return Ok("signature"),
            Err(_) => return Err("payload verification failed"),
        };
        let body = record.message().try_into().map_err(|_| "body size")?;
        let Ok(result) = history.apply_verified(body) else {
            return Ok("account");
        };
        let (original, signature) = corpus.item(index)?;
        if body != original
            || record.signature() != signature
            || result != receipt
            || history.state() != live
        {
            return Ok("sequence");
        }
    }
    match read(&mut input, &mut calls, &mut [0])? {
        0 => Ok("ok"),
        _ => Ok("length"),
    }
}

// Vary how much of each request succeeds. Initial interruptions let a
// one-byte reader hit the exact budget boundary at the EOF probe.
struct Fragments<'a> {
    bytes: &'a [u8],
    limit: usize,
    interrupts: usize,
    calls: usize,
}

impl Read for Fragments<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        assert!((1..=1024).contains(&out.len()));
        self.calls += 1;
        if self.calls <= self.interrupts {
            return Err(ErrorKind::Interrupted.into());
        }
        let n = self.limit.min(out.len());
        self.bytes.read(out.split_at_mut(n).0)
    }
}

fn read_boundaries(corpus: &Corpus, bytes: &[u8]) -> Check<()> {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::UnexpectedEof.into())
        }
    }

    assert_eq!(bytes.len(), 17_135);
    let parts = |limit, interrupts| Fragments {
        bytes,
        limit,
        interrupts,
        calls: 0,
    };
    for limit in [1, 113, 114, 115, 1024] {
        let mut reader = parts(limit, 4096);
        assert_eq!(receive(corpus, &mut reader)?, "ok");
        assert!(reader.bytes.is_empty());
        if limit == 1 {
            assert_eq!(reader.calls, 21_232);
        }
    }
    for interruptions in [4097, usize::MAX] {
        let mut reader = parts(1, interruptions);
        assert_eq!(receive(corpus, &mut reader), Err("read budget"));
        assert_eq!(reader.calls, 21_232);
    }
    assert_eq!(receive(corpus, Broken), Err("stream input failed"));
    for end in [3, 4 + 113, 4 + 114, 17_135] {
        let failed = bytes.split_at(end).0.chain(Broken);
        assert_eq!(receive(corpus, failed), Err("stream input failed"));
    }
    for end in [0, 1, 3, 4, 117, 118, FRAME - 1, FRAME, 17_134] {
        assert_eq!(receive(corpus, bytes.split_at(end).0)?, "length");
    }
    Ok(())
}

#[test]
fn five_frames() -> Check<()> {
    let corpus = Corpus::load()?;
    let mut bytes = stream(&corpus, &ORDER)?;
    read_boundaries(&corpus, &bytes)?;
    for (order, result, consumed) in [
        ([1, 0, 0, 2, 1], "account", FRAME),
        ([0, 1, 1, 2, 1], "sequence", 3 * FRAME),
    ] {
        let wrong = stream(&corpus, &order)?;
        let mut source = wrong.as_slice();
        assert_eq!(receive(&corpus, &mut source)?, result);
        assert_eq!(source, wrong.split_at(consumed).1);
    }
    bytes.extend_from_slice(&[9, 10]);
    let mut extra = bytes.as_slice();
    assert_eq!(receive(&corpus, &mut extra)?, "length");
    assert_eq!(extra, [10]);
    // A frame failure wins over the trailing bytes. Measure where reading stopped.
    for (offset, reason, consumed) in [
        (3, "frame", 4),
        (FRAME + 1, "frame", FRAME + 4),
        (102, "signature", FRAME),
        (6972, "signature", 3 * FRAME),
        (17_134, "signature", 5 * FRAME),
    ] {
        *bytes.get_mut(offset).ok_or("test byte")? ^= 1;
        let mut source = bytes.as_slice();
        assert_eq!(receive(&corpus, &mut source)?, reason);
        assert_eq!(source, bytes.split_at(consumed).1);
        *bytes.get_mut(offset).ok_or("test byte")? ^= 1;
    }
    drop(bytes);
    if let Some(mode) = std::env::var_os("QGENESIS_OFFLINE_REPLAY") {
        if mode != "stream" {
            return Err("invalid fragmented replay mode");
        }
        let result = receive(&corpus, io::stdin().lock())?;
        writeln!(io::stderr().lock(), "QG104 stream {result}").map_err(|_| "stream report")?;
    }
    Ok(())
}
