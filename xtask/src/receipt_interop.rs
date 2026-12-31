//! I96. Independently reconstruct three public ML-DSA-65 receipts with OpenSSL.

use super::{CONTEXT, Expect, FILE, OpenSsl, SIZE, parse};
use crate::{
    Result, decode_hex,
    history_vectors::{Corpus, PIN},
    interop::exact_test,
    openssl::read_fixture,
    policy,
    scratch::Scratch,
};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
};

type Digest = [u8; 32];
const PIN_A: &str = "f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b";
const RETIRED: &str = "962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777";
const REVOKED: &str = "416ba943009c0ca553bf89f603e270bc3820fb1cb1c73073364ed45803c11195";

// OpenSSL 3.5.9, I96.3. In each row the first three answers are hashes of
// the exact snapshot, body and signature. The last is the outer receipt.
struct Answer {
    time: u64,
    snapshot: &'static str,
    body: &'static str,
    signature: &'static str,
    receipt: &'static str,
}

const ANSWERS: [Answer; 3] = [
    Answer {
        time: 14,
        snapshot: "be31335b49748022eaa83a16b5754eaca0a483172444e077340c5d6ae0d9560a",
        body: "591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c",
        signature: "f7a0d3b49458a0a6eaa06695abe9c3649b41e32e1bb6d1d5bd4a102b4bbcafc6",
        receipt: "08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606",
    },
    Answer {
        time: 21,
        snapshot: "5edeb61ac91b1a925038e5994dc56a4bb0d3e677a582b07431a194cc21428b98",
        body: "4f99be6b1e911694c6a53541edd187e2e6b1351c7a839870f2abb3a37201274e",
        signature: "104e50d1be242238e441febaf9d100fe26a6a9285ac9f35f2154a0bdd816f228",
        receipt: "7b670f882d277edfc9ecd8e5bc0eecf8c3bc25fd7ca26ef533a7d9a1cfa4bf80",
    },
    Answer {
        time: 22,
        snapshot: "852abb521a4392746419d17d163f98bc5df3ac82d212fff2b817e85bbf8c2179",
        body: "1bd41c27c25382b937da591f6993bcf1c49774c5190939704e5f5e68c318694a",
        signature: "2c862b639af45f11666e2620abd02422652b25700599131e73e66ef85d4b6368",
        receipt: "52ae2088e86fab57cfe36bf6d675ceeb29d57f887173fcd425c2e756b3ab131d",
    },
];

fn snapshot(time: u64) -> Result<Vec<u8>> {
    let (fields, state) = match time {
        14 => ([7_u64, 4, 10, 30], 0),
        21 | 22 => ([8, 5, 20, 40], 0),
        23 => ([9, 5, 20, 40], 2),
        _ => return Err("unknown checkpoint in fixture".into()),
    };
    let mut bytes = Vec::with_capacity(127);
    bytes.extend(b"QGV1\x06\x09");
    bytes.extend(fields.into_iter().flat_map(u64::to_be_bytes));
    let pin = if time == 14 { decode_hex(PIN_A)? } else { PIN };
    bytes.extend(pin);
    bytes.extend(b"node-AQGX/TX/v1");
    bytes.push(state);
    bytes.extend(time.to_be_bytes());
    if time == 14 {
        bytes.push(0);
    } else {
        bytes.push(1);
        bytes.extend(decode_hex::<32>(RETIRED)?);
    }
    Ok(bytes)
}

fn receipt(snapshot: Digest, body: Digest, signature: Digest) -> [u8; 100] {
    let mut bytes = [0; 100];
    bytes[..4].copy_from_slice(b"QGR1");
    bytes[4..].copy_from_slice([snapshot, body, signature].as_flattened());
    bytes
}

fn checked_digest(tool: &OpenSsl<'_>, data: &[u8], expected: &Digest) -> Result<Digest> {
    let input = tool.dir.join("digest.bin");
    fs::write(&input, data)?;
    let actual = tool.invoke(
        Command::new(&tool.binary)
            .args(["dgst", "-sha3-256", "-binary"])
            .arg(input),
        Expect::Digest(expected),
    )?;
    Ok(actual.as_slice().try_into()?)
}

fn check_receipt(
    tool: &OpenSsl<'_>,
    body: &[u8; 114],
    signature: &[u8; 3309],
    answer: &Answer,
) -> Result<()> {
    let hash = |label: &str, input: &[u8], expected: &str| -> Result<Digest> {
        checked_digest(tool, input, &decode_hex(expected)?)
            .map_err(|e| format!("time {} {label}: {e}", answer.time).into())
    };
    let outer = receipt(
        hash("checkpoint", &snapshot(answer.time)?, answer.snapshot)?,
        hash("body", body, answer.body)?,
        hash("signature", signature, answer.signature)?,
    );
    hash("receipt", &outer, answer.receipt)?;
    Ok(())
}

fn cross_check(
    tool: &OpenSsl<'_>,
    body: &[u8; 114],
    signature: &[u8; 3309],
    signer: &Path,
    other: &Path,
) -> Result<()> {
    fs::write(tool.dir.join("body.bin"), body)?;
    fs::write(tool.dir.join("sig.bin"), signature)?;
    tool.verify(signer, "body.bin", CONTEXT, Expect::Valid)?;
    tool.verify(other, "body.bin", CONTEXT, Expect::Invalid("ML-DSA-65"))
}

pub(crate) fn run() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    exact_test("tests::rotated_ledger::three_commits_across_rotation")?;
    let pairs = parse(&read_fixture(FILE, SIZE)?)?;
    let [a, _] = &pairs
        .iter()
        .find(|pair| pair.set == "ML-DSA-65")
        .ok_or("missing ML-DSA-65")?
        .samples;
    let corpus = Corpus::load()?;
    let dir = Scratch::new()?;
    let (tool, version) = OpenSsl::open(dir.path())?;
    checked_digest(&tool, &a.der, &decode_hex(PIN_A)?).map_err(|e| format!("A pin: {e}"))?;
    checked_digest(&tool, &corpus.der, &PIN).map_err(|e| format!("C pin: {e}"))?;
    let raw = a.der.get(22..).ok_or("missing raw ML-DSA-65 key")?;
    checked_digest(&tool, raw, &decode_hex(RETIRED)?).map_err(|e| format!("retired A: {e}"))?;
    let old = tool.dir.join("a.der");
    let current = tool.dir.join("c.der");
    fs::write(&old, &a.der)?;
    fs::write(&current, corpus.der.as_slice())?;
    for (index, answer) in ANSWERS.iter().enumerate() {
        let (body, c_sig) = corpus.item(index)?;
        cross_check(&tool, body, c_sig, &current, &old)
            .map_err(|e| format!("C sample {index}: {e}"))?;
        // C's signature on the first body is a retry. Only A was enrolled at 14.
        let signature = if index == 0 {
            let first = a.signature.as_slice().try_into()?;
            cross_check(&tool, body, first, &old, &current)
                .map_err(|e| format!("A sample: {e}"))?;
            first
        } else {
            c_sig
        };
        check_receipt(&tool, body, signature, answer)?;
    }
    checked_digest(&tool, &snapshot(23)?, &decode_hex(REVOKED)?)
        .map_err(|e| format!("revoked checkpoint: {e}"))?;
    writeln!(
        io::stdout().lock(),
        "OpenSSL {version}: 4 signatures verified, 4 cross-key rejections, 3 receipts and revoked checkpoint matched"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_follow_the_timeline() -> Result<()> {
        let first = snapshot(14)?;
        let second = snapshot(21)?;
        let mut third = snapshot(22)?;
        let mut revoked = snapshot(23)?;
        assert_eq!(first.len(), 95);
        assert_eq!(second.len(), 127);
        let header = decode_hex::<38>(
            "51475631060900000000000000070000000000000004000000000000000a000000000000001e",
        )?;
        assert!(first.starts_with(&header));
        let rotated = decode_hex::<38>(
            "5147563106090000000000000008000000000000000500000000000000140000000000000028",
        )?;
        assert!(second.starts_with(&rotated));
        for bytes in [&first, &second] {
            assert_eq!(bytes.get(70..85), Some(b"node-AQGX/TX/v1".as_slice()));
        }
        assert_eq!(first.get(85..), Some(&[0, 0, 0, 0, 0, 0, 0, 0, 14, 0][..]));
        assert_eq!(first.get(38..70), Some(decode_hex::<32>(PIN_A)?.as_slice()));
        assert_eq!(second.get(38..70), Some(PIN.as_slice()));
        assert_eq!(
            second.get(95..),
            Some(decode_hex::<32>(RETIRED)?.as_slice())
        );
        assert_eq!(
            second.get(85..95),
            Some(&[0, 0, 0, 0, 0, 0, 0, 0, 21, 1][..])
        );
        for (offset, old, new) in [(13, 9, 8), (85, 2, 0), (93, 23, 22)] {
            let field = revoked.get_mut(offset).ok_or("short snapshot")?;
            assert_eq!(*field, old);
            *field = new;
        }
        assert_eq!(revoked, third);
        assert_eq!(third.get(93), Some(&22));
        *third.get_mut(93).ok_or("missing time")? = 21;
        assert_eq!(third, second);
        assert!(snapshot(20).is_err());
        Ok(())
    }

    #[test]
    fn receipt_fields_are_ordered() -> Result<()> {
        let bytes = receipt([1; 32], [2; 32], [3; 32]);
        assert_eq!(bytes.len(), 100);
        assert_eq!(bytes.get(..4), Some(b"QGR1".as_slice()));
        for (offset, value) in [(4, 1), (36, 2), (68, 3)] {
            assert_eq!(bytes.get(offset..offset + 32), Some([value; 32].as_slice()));
        }
        let [a, b, c] = &ANSWERS;
        assert_eq!([a.time, b.time, c.time], [14, 21, 22]);
        for (original, swapped) in [(a, b), (b, c), (c, a)] {
            let result = decode_hex::<32>(original.receipt)?;
            let expect = Expect::Digest(&result);
            expect.check(Some(0), &result, b"")?;
            assert!(
                expect
                    .check(Some(0), &decode_hex::<32>(swapped.receipt)?, b"")
                    .is_err()
            );
            assert!(expect.check(Some(0), &result[..31], b"").is_err());
            assert!(expect.check(Some(1), &result, b"").is_err());
            assert!(expect.check(Some(0), &result, b"error").is_err());
        }
        Ok(())
    }
}
