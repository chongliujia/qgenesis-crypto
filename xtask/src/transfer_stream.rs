//! Receive exactly one finite H74 stream. No externally supplied key or routing policy.

use crate::{
    Result,
    history_vectors::{Corpus, ORDER},
    interop, policy,
    scratch::Scratch,
    signature_interop::TransferVerifier,
    signed_stream::{read_frame, write_frame},
    transfer_history::{
        History,
        Outcome::{Applied, Duplicate},
    },
};
use std::{
    io::{self, IsTerminal, Read, Write},
    path::Path,
};

pub(super) const REPORT: &[u8] = b"frames=5 applied=3 duplicates=2 state=[0, 2300, 10]\n";

pub(super) fn send(corpus: &Corpus, mut out: impl Write) -> Result<()> {
    for index in ORDER {
        let (body, signature) = corpus.item(index)?;
        write_frame(&mut out, body, signature)?;
    }
    out.flush()?;
    Ok(())
}

pub(super) fn receive(
    corpus: &Corpus,
    mut input: impl Read,
    mut output: impl Write,
    mut verify: impl FnMut(&[u8; 114], &[u8; 3309]) -> Result<()>,
) -> Result<()> {
    // A retry must return the original post-transfer state, even if later
    // transfers have already been applied. Each incoming frame is verified.
    let receipts = [
        Applied([750, 1550, 8]),
        Applied([500, 1800, 9]),
        Duplicate([750, 1550, 8]),
        Applied([0, 2300, 10]),
        Duplicate([500, 1800, 9]),
    ];
    let mut history = History::new();
    let mut body = [0; 114];
    let mut signature = [0; 3309];
    for (position, (index, expected)) in ORDER.into_iter().zip(receipts).enumerate() {
        if !read_frame(&mut input, &mut body, &mut signature)? {
            return Err(format!("missing signed frame {position}").into());
        }
        verify(&body, &signature).map_err(|e| format!("frame {position} verification: {e}"))?;
        let receipt = history
            .apply_verified(&body)
            .map_err(|e| format!("frame {position} refused: {e:?}"))?;
        if corpus.item(index)? != (&body, &signature) || receipt != expected {
            return Err(format!("unexpected frame or receipt at position {position}").into());
        }
    }
    // Read at most one extra byte. A valid prefix cannot authorize a report.
    if io::copy(&mut input.take(1), &mut io::sink())? != 0 {
        return Err("trailing data after signed transfers".into());
    }
    if history.state() != [0, 2300, 10] {
        return Err("unexpected final ledger state".into());
    }
    output.write_all(REPORT)?;
    output.flush()?;
    Ok(())
}

pub(super) fn run(mode: &str) -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    let corpus = Corpus::load()?;
    match mode {
        "send" if io::stdout().is_terminal() => {
            Err("redirect binary stdout to a file or pipe".into())
        }
        "send" => send(&corpus, io::stdout().lock()),
        "receive" if io::stdin().is_terminal() => {
            Err("supply a finite signed stream on stdin".into())
        }
        "receive" | "corpus" => {
            let dir = Scratch::new()?;
            let verifier = TransferVerifier::open(dir.path(), &corpus.der)?;
            if mode == "receive" {
                return receive(
                    &corpus,
                    io::stdin().lock(),
                    io::stdout().lock(),
                    |body, sig| verifier.verify(body, sig),
                );
            }
            interop::exact_test("tests::history_cases::pinned_corpus_and_crossed_signatures")?;
            verifier.replay_corpus(&corpus)?;
            writeln!(
                io::stdout().lock(),
                "signed corpus: 7 verified, Rust rejected 42 crossed signatures and 7 contexts, OpenSSL rejected 7 changed bodies and 7 contexts"
            )?;
            Ok(())
        }
        _ => Err("unknown transfer stream operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn complete_stream_verifies_retries() -> Result<()> {
        let corpus = Corpus::load()?;
        let mut bytes = Vec::new();
        send(&corpus, &mut bytes)?;
        assert_eq!(bytes.len(), 17_135);
        assert_eq!(bytes.first_chunk::<4>(), Some(&[0, 0, 13, 95]));
        let mut seen = [0, 1, 0, 2, 1].into_iter();
        let mut output = Vec::new();
        receive(&corpus, bytes.as_slice(), &mut output, |body, sig| {
            assert_eq!(
                corpus.item(seen.next().ok_or("unexpected frame")?)?,
                (body, sig)
            );
            Ok(())
        })?;
        assert_eq!(seen.next(), None);
        assert_eq!(
            output,
            b"frames=5 applied=3 duplicates=2 state=[0, 2300, 10]\n"
        );
        for denied in 0..5 {
            let mut calls = 0;
            output.clear();
            let failure = receive(&corpus, bytes.as_slice(), &mut output, |_, _| {
                calls += 1;
                if calls == denied + 1 {
                    return Err("verifier stopped".into());
                }
                Ok(())
            });
            assert!(failure.is_err());
            assert_eq!(calls, denied + 1);
            assert!(output.is_empty());
        }
        Ok(())
    }

    #[test]
    fn no_report_for_partial_or_extra_data() -> Result<()> {
        let corpus = Corpus::load()?;
        let mut bytes = Vec::new();
        send(&corpus, &mut bytes)?;
        let mut output = Vec::new();
        for frame in 0..5 {
            for offset in [0, 1, 3, 4, 117, 118, 3426] {
                let prefix = bytes.split_at(3427 * frame + offset).0;
                let mut seen = 0;
                let result = receive(&corpus, prefix, &mut output, |_, _| {
                    seen += 1;
                    Ok(())
                });
                assert!(result.is_err());
                assert_eq!(seen, frame);
                assert!(output.is_empty());
            }
        }
        bytes.extend_from_slice(&[0; 64]);
        let mut reader = Cursor::new(&bytes);
        assert!(receive(&corpus, &mut reader, &mut output, |_, _| Ok(())).is_err());
        assert_eq!(reader.position(), 17_136);
        assert!(output.is_empty());
        let mut short = [0; 119];
        assert!(send(&corpus, &mut short[..]).is_err());
        Ok(())
    }

    #[test]
    fn signed_business_failures_discard_the_batch() -> Result<()> {
        let corpus = Corpus::load()?;
        for (index, reason) in [
            (2, "Gap"),
            (3, "Conflict"),
            (4, "Funds"),
            (5, "Zero"),
            (6, "Routing"),
        ] {
            let mut bytes = Vec::new();
            for row in [0, index] {
                let (body, sig) = corpus.item(row)?;
                write_frame(&mut bytes, body, sig)?;
            }
            let mut output = Vec::new();
            let error = receive(&corpus, bytes.as_slice(), &mut output, |_, _| Ok(()))
                .err()
                .ok_or("accepted invalid transfer")?;
            assert_eq!(error.to_string(), format!("frame 1 refused: {reason}"));
            assert!(output.is_empty());
        }
        Ok(())
    }
}
