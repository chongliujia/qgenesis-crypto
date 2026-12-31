//! H106. The local plan sets the batch boundaries on an open byte stream.
//! Only the candidate ledger rolls back. Observed time always stays live.

extern crate std;

#[path = "session/durable.rs"]
mod durable;
#[path = "session/journal.rs"]
mod journal;

use super::{
    Applied, CONTEXT, Corpus, Dsa65, Duplicate, Error, FIRST, FRAME, History, ORDER, Outcome, PIN,
    Pin, SECOND, START, Scheme, THIRD, stream,
};
use crate::verification::registry::{
    Registration, Verifier,
    attached::{Error as InputError, Progress},
};
use std::io::{self, ErrorKind, Read, Write};

type Check<T> = Result<T, &'static str>;
type Step = (usize, Outcome, [u64; 3]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Batch {
    A,
    B,
}

impl Batch {
    fn plan(self) -> &'static [Step] {
        // H75.2. Each step has an original receipt and a current balance.
        match self {
            Self::A => &[(0, Applied(FIRST), FIRST), (1, Applied(SECOND), SECOND)],
            Self::B => &[
                (0, Duplicate(FIRST), SECOND),
                (2, Applied(THIRD), THIRD),
                (1, Duplicate(SECOND), THIRD),
            ],
        }
    }

    fn ack(self) -> &'static [u8] {
        match self {
            Self::A => b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n",
            Self::B => b"QG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n",
        }
    }
}

// Reading may cross frame boundaries, but never ask for bytes of the next batch.
struct Window<'r, R> {
    source: &'r mut R,
    unread: usize,
    calls: usize,
    bytes: [u8; 4096],
    start: usize,
    end: usize,
}

impl<'r, R: Read> Window<'r, R> {
    fn new(source: &'r mut R, batch: Batch) -> Self {
        // The only plans are 2 or 3 fixed-size frames, well within u32.
        let unread = batch.plan().len() * FRAME;
        Self {
            source,
            unread,
            calls: unread + 4096,
            bytes: [0; 4096],
            start: 0,
            end: 0,
        }
    }

    fn part(&mut self) -> Check<&[u8]> {
        while self.start == self.end {
            let size = self.unread.min(self.bytes.len());
            if size == 0 {
                return Err("batch exhausted");
            }
            self.calls = self.calls.checked_sub(1).ok_or("read budget")?;
            let room = self.bytes.get_mut(..size).ok_or("buffer size")?;
            match self.source.read(room) {
                Ok(0) => return Err("length"),
                Ok(n) if n <= size => {
                    self.unread -= n;
                    self.start = 0;
                    self.end = n;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                _ => return Err("read failure"),
            }
        }
        self.bytes.get(self.start..self.end).ok_or("buffer range")
    }

    fn header(&mut self) -> Check<()> {
        let mut header = [0; 4];
        let mut out = header.as_mut_slice();
        while !out.is_empty() {
            let bytes = self.part()?;
            let take = out.len().min(bytes.len());
            let (dst, rest) = out.split_at_mut(take);
            dst.copy_from_slice(bytes.split_at(take).0);
            out = rest;
            self.start += take;
        }
        if header != [0, 0, 0x0d, 0x5f] {
            return Err("frame");
        }
        Ok(())
    }

    fn fill(
        &mut self,
        packet: &mut crate::verification::registry::attached::Attached<'_, '_>,
    ) -> Check<()> {
        loop {
            let bytes = self.part()?;
            match packet.feed(bytes).map_err(|_| "feed failure")? {
                Progress::Pending(_) => self.start = self.end,
                Progress::Complete(rest) => {
                    // T105 lends a suffix of this window. Leave it in place
                    // for the next header, even if we received only part of it.
                    let kept = rest.len();
                    self.start = self.end.checked_sub(kept).ok_or("suffix length")?;
                    return Ok(());
                }
            }
        }
    }
}

struct Session<'a> {
    corpus: &'a Corpus,
    signer: Verifier<'a>,
    ledger: History,
    last: Option<Batch>,
}

fn registration(corpus: &Corpus) -> Registration<'_> {
    Registration {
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
    }
}

impl<'a> Session<'a> {
    fn new(corpus: &'a Corpus) -> Check<Self> {
        let signer = Verifier::new(registration(corpus)).map_err(|_| "fixture SPKI")?;
        Ok(Self {
            corpus,
            signer,
            ledger: History::new(),
            last: None,
        })
    }

    fn receive(&mut self, batch: Batch, source: &mut impl Read, now: u64) -> Check<()> {
        let retry = self.last == Some(batch);
        if !retry
            && !matches!(
                (self.last, batch),
                (None, Batch::A) | (Some(Batch::A), Batch::B)
            )
        {
            return Err("batch order");
        }
        let mut window = Window::new(source, batch);
        let mut workspace = [0; 3423];
        let mut staged = self.ledger.clone();
        for (index, receipt, live) in batch.plan() {
            window.header()?;
            let mut packet = self
                .signer
                .begin_attached(now, CONTEXT, 114, &mut workspace)
                .map_err(|_| "authorization")?;
            window.fill(&mut packet)?;
            let record = match packet.finish(&mut self.signer, now) {
                Ok(record) => record,
                Err(InputError::Verification(Error::InvalidSignature)) => return Err("signature"),
                Err(_) => return Err("verification failure"),
            };
            let body = record.message().try_into().map_err(|_| "body size")?;
            let outcome = staged.apply_verified(body).map_err(|_| "account")?;
            let (original, signature) = self.corpus.item(*index)?;
            if body != original || record.signature() != signature {
                return Err("sequence");
            }
            if retry {
                let first = match receipt {
                    Applied(state) | Duplicate(state) => *state,
                };
                if outcome != Duplicate(first) || staged != self.ledger {
                    return Err("retry mismatch");
                }
            } else if &outcome != receipt || staged.state() != *live {
                return Err("receipt mismatch");
            }
        }
        if window.unread != 0 || window.start != window.end {
            return Err("unconsumed batch bytes");
        }
        self.ledger = staged;
        self.last = Some(batch);
        Ok(())
    }

    fn respond(&mut self, batch: Batch, source: &mut impl Read, out: &mut impl Write) -> Check<()> {
        self.receive(batch, source, 14)?;
        // On a retry the sender gets the original batch receipt. An output
        // failure does not undo the batch that just committed.
        out.write_all(batch.ack())
            .and_then(|()| out.flush())
            .map_err(|_| "ack failure")
    }
}

// H110 counts only bytes returned to the current batch by successful reads.
// The H108 receiver already has this count in its capture buffer.
struct Count<'a, R> {
    source: &'a mut R,
    received: usize,
}

impl<R: Read> Read for Count<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(buf)?;
        if n > buf.len() {
            return Err(io::Error::other("invalid read"));
        }
        // Window limits the sum to at most 10,281 bytes.
        self.received += n;
        Ok(n)
    }
}

fn report_lengths() -> bool {
    std::env::var_os("QGENESIS_SESSION_LENGTH").is_some_and(|s| s == "1")
}

fn reject(
    out: &mut impl Write,
    batch: Batch,
    received: usize,
    reason: &str,
    detailed: bool,
) -> Check<()> {
    if detailed && reason == "length" {
        if received >= batch.plan().len() * FRAME {
            return Err("invalid short count");
        }
        writeln!(out, "QG106 reject length {batch:?} {received}")
    } else {
        writeln!(out, "QG106 reject {reason}")
    }
    .and_then(|()| out.flush())
    .map_err(|_| "report failure")
}

fn serve(corpus: &Corpus, mut source: impl Read, mut out: impl Write, detailed: bool) -> Check<()> {
    let mut session = Session::new(corpus)?;
    for batch in [Batch::A, Batch::B] {
        let mut input = Count {
            source: &mut source,
            received: 0,
        };
        match session.respond(batch, &mut input, &mut out) {
            Ok(()) => (),
            Err(reason @ ("length" | "frame" | "signature" | "account" | "sequence")) => {
                return reject(&mut out, batch, input.received, reason, detailed);
            }
            Err(reason) => return Err(reason),
        }
    }
    Ok(())
}

#[test]
fn open_pipe() -> Check<()> {
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let mut input = bytes.as_slice().chain(&b"following data"[..]);
    let mut output = std::vec::Vec::new();
    serve(&corpus, &mut input, &mut output, false)?;
    assert_eq!(input.into_inner(), (&[][..], &b"following data"[..]));
    assert_eq!(output, b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\nQG106 B applied=1 duplicates=2 state=[0, 2300, 10]\n");
    if let Some(mode) = std::env::var_os("QGENESIS_SESSION") {
        if mode != "receive" {
            return Err("unknown session");
        }
        serve(
            &corpus,
            io::stdin().lock(),
            io::stderr().lock(),
            report_lengths(),
        )?;
    }
    Ok(())
}

#[test]
fn short_batch_counts() -> Check<()> {
    struct Split<'a>(&'a [u8], bool);
    impl Read for Split<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.1 {
                self.1 = false;
                return Err(ErrorKind::Interrupted.into());
            }
            let limit = out.len().min(119);
            self.0.read(out.split_at_mut(limit).0)
        }
    }
    let corpus = Corpus::load()?;
    let input = stream(&corpus, &ORDER)?;
    for (base, batch, lengths) in [
        (0, "A", [0, 1, 4, 3427, 4096, 6853]),
        (6854, "B", [0, 3, 3428, 4095, 6854, 10280]),
    ] {
        for n in lengths {
            let mut out = std::vec::Vec::new();
            serve(
                &corpus,
                Split(input.split_at(base + n).0, true),
                &mut out,
                true,
            )?;
            let prefix = if base == 0 {
                ""
            } else {
                "QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\n"
            };
            assert_eq!(
                out,
                std::format!("{prefix}QG106 reject length {batch} {n}\n").as_bytes()
            );
        }
    }
    let mut out = std::vec::Vec::new();
    serve(&corpus, input.split_at(1).0, &mut out, false)?;
    assert_eq!(out, b"QG106 reject length\n");
    out.clear();
    serve(&corpus, input.split_at(6854).0, &mut out, false)?;
    assert_eq!(
        out,
        b"QG106 A applied=2 duplicates=0 state=[500, 1800, 9]\nQG106 reject length\n"
    );
    out.clear();
    assert_eq!(
        reject(&mut out, Batch::B, 10281, "length", true),
        Err("invalid short count")
    );
    assert!(out.is_empty());
    Ok(())
}

#[test]
fn batch_recovery() -> Check<()> {
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let (a, b) = bytes.split_at(6854);
    let mut s = Session::new(&corpus)?;
    let receive = |s: &mut Session<'_>, batch, mut part: &[u8]| s.receive(batch, &mut part, 14);
    assert_eq!(receive(&mut s, Batch::B, b), Err("batch order"));
    for end in [0, 1, 4, 118, FRAME, 6853] {
        assert_eq!(receive(&mut s, Batch::A, a.split_at(end).0), Err("length"));
        assert_eq!(s.ledger, History::new());
        assert_eq!(s.last, None);
    }
    assert_eq!(s.ledger.state(), START);
    let mut both = bytes.as_slice();
    s.receive(Batch::A, &mut both, 14)?;
    assert_eq!(both, b);
    reject_incomplete_batches(&mut s, b)?;
    s.receive(Batch::B, &mut both, 15)?;
    assert!(both.is_empty());
    assert_eq!(s.ledger.state(), THIRD);
    assert_eq!(s.receive(Batch::A, &mut &a[..], 16), Err("batch order"));
    assert_eq!(receive(&mut s, Batch::B, b), Err("authorization"));
    assert_eq!(s.receive(Batch::B, &mut &b[..], 30), Err("authorization"));
    assert_eq!(s.signer.status().3, 30);
    assert_eq!(s.ledger.state(), THIRD);
    Ok(())
}

fn reject_incomplete_batches(s: &mut Session<'_>, b: &[u8]) -> Check<()> {
    let committed = s.ledger.clone();
    assert_eq!(committed.state(), SECOND);
    let corpus = s.corpus;
    let mut retry = |mut bytes: &[u8], reason: &'static str| {
        assert_eq!(s.receive(Batch::B, &mut bytes, 14), Err(reason));
        assert_eq!(s.ledger, committed);
        assert_eq!(s.last, Some(Batch::A));
    };
    for end in [1, 3, FRAME + 2, 2 * FRAME, 10280] {
        retry(b.split_at(end).0, "length");
    }
    // All of these fail after the third payment was staged.
    for (offset, reason) in [(6857, "frame"), (10280, "signature")] {
        let mut bad = b.to_vec();
        *bad.get_mut(offset).ok_or("fixture")? ^= 1;
        retry(&bad, reason);
    }
    for (row, reason) in [(3, "account"), (0, "sequence")] {
        let wrong = stream(corpus, &[0, 2, row])?;
        retry(&wrong, reason);
    }
    Ok(())
}

#[test]
fn lost_receipts() -> Check<()> {
    struct LostAck;
    impl Write for LostAck {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(ErrorKind::BrokenPipe.into())
        }
    }

    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let (a, b) = bytes.split_at(6854);
    let mut s = Session::new(&corpus)?;
    for (batch, input, state) in [(Batch::A, a, SECOND), (Batch::B, b, THIRD)] {
        let mut source = input;
        assert_eq!(
            s.respond(batch, &mut source, &mut LostAck),
            Err("ack failure")
        );
        assert_eq!(s.ledger.state(), state);
        let before = s.ledger.clone();
        let mut bad = input.to_vec();
        *bad.last_mut().ok_or("fixture")? ^= 1;
        let mut reply = std::vec::Vec::new();
        assert_eq!(
            s.respond(batch, &mut bad.as_slice(), &mut reply),
            Err("signature")
        );
        assert_eq!(before, s.ledger);
        assert!(reply.is_empty());
        let mut fresh = input;
        s.respond(batch, &mut fresh, &mut reply)?;
        assert_eq!(reply, batch.ack());
        assert_eq!(before, s.ledger);
        assert!(fresh.is_empty());
    }
    Ok(())
}

#[test]
fn read_limits() -> Check<()> {
    struct Fragments<'a> {
        bytes: &'a [u8],
        max: usize,
        interrupted: usize,
        calls: usize,
    }
    impl Read for Fragments<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!((1..=4096).contains(&buf.len()));
            self.calls += 1;
            if self.calls <= self.interrupted {
                return Err(ErrorKind::Interrupted.into());
            }
            let take = self.max.min(buf.len());
            self.bytes.read(buf.split_at_mut(take).0)
        }
    }
    let corpus = Corpus::load()?;
    let bytes = stream(&corpus, &ORDER)?;
    let mut s = Session::new(&corpus)?;
    let (a, b) = bytes.split_at(6854);
    for (batch, input) in [(Batch::A, a), (Batch::B, b)] {
        let prior = s.ledger.clone();
        let parts = |max, interrupted| Fragments {
            bytes: input,
            max,
            interrupted,
            calls: 0,
        };
        for interrupts in [4097, usize::MAX] {
            let mut data = parts(1, interrupts);
            assert_eq!(s.receive(batch, &mut data, 14), Err("read budget"));
            assert_eq!(data.calls, input.len() + 4096);
            assert_eq!(s.ledger, prior);
        }
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(ErrorKind::UnexpectedEof.into())
            }
        }
        let mut broken = input.split_at(input.len() - 1).0.chain(Broken);
        assert_eq!(s.receive(batch, &mut broken, 14), Err("read failure"));
        assert_eq!(s.ledger, prior);
        for max in [1, 118, 3426, 3427, 3428, 3429, 3430, 4096] {
            let mut data = parts(max, 4096);
            s.receive(batch, &mut data, 14)?;
            assert!(data.bytes.is_empty());
            assert_eq!(data.calls, 4096 + input.len().div_ceil(max));
        }
    }
    Ok(())
}
