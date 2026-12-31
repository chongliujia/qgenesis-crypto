//! Offline replay of public transaction signatures with a local OpenSSL CLI.

#[path = "document_interop.rs"]
pub(super) mod document;
#[path = "receipt_interop.rs"]
pub(super) mod receipts;

use crate::{
    Result,
    openssl::{binary, hex, read_fixture, supported},
    policy,
    scratch::Scratch,
    transfer,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const FILE: &str = "tests/vectors/transfer-signatures.txt";
const SIZE: usize = 1_319_304;
const VALID: &[u8] = b"Signature Verified Successfully\n";
const INVALID: &[u8] = b"Signature Verification Failure\n";
const CONTEXT: &str = "context-string:QGX/TX/v1";
const WRONG_CONTEXT: &str = "context-string:QGX/TX/v2";

// Pure-mode OID suffix, public key and signature bytes in the import record.
const ROWS: [(&str, u8, usize, usize); 15] = [
    ("ML-DSA-44", 17, 1312, 2420),
    ("ML-DSA-65", 18, 1952, 3309),
    ("ML-DSA-87", 19, 2592, 4627),
    ("SLH-DSA-SHA2-128s", 20, 32, 7856),
    ("SLH-DSA-SHA2-128f", 21, 32, 17088),
    ("SLH-DSA-SHA2-192s", 22, 48, 16224),
    ("SLH-DSA-SHA2-192f", 23, 48, 35664),
    ("SLH-DSA-SHA2-256s", 24, 64, 29792),
    ("SLH-DSA-SHA2-256f", 25, 64, 49856),
    ("SLH-DSA-SHAKE-128s", 26, 32, 7856),
    ("SLH-DSA-SHAKE-128f", 27, 32, 17088),
    ("SLH-DSA-SHAKE-192s", 28, 48, 16224),
    ("SLH-DSA-SHAKE-192f", 29, 48, 35664),
    ("SLH-DSA-SHAKE-256s", 30, 64, 29792),
    ("SLH-DSA-SHAKE-256f", 31, 64, 49856),
];

struct Sample {
    der: Vec<u8>,
    signature: Vec<u8>,
}

struct Pair {
    set: &'static str,
    samples: [Sample; 2],
}

fn spki(oid: u8, key: &[u8]) -> Result<Vec<u8>> {
    // Independent DER headers. BIT STRING includes one unused-bits byte.
    // Outer contents include the 13-byte AlgorithmIdentifier and the bit string TLV.
    let (sequence, bits): (&[u8], &[u8]) = match key.len() {
        1312 => (&[0x30, 0x82, 5, 0x32], &[3, 0x82, 5, 0x21, 0]),
        1952 => (&[0x30, 0x82, 7, 0xb2], &[3, 0x82, 7, 0xa1, 0]),
        2592 => (&[0x30, 0x82, 10, 0x32], &[3, 0x82, 10, 0x21, 0]),
        32 => (&[0x30, 48], &[3, 33, 0]),
        48 => (&[0x30, 64], &[3, 49, 0]),
        64 => (&[0x30, 80], &[3, 65, 0]),
        _ => return Err("unexpected signature public key length".into()),
    };
    let algorithm = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, oid];
    Ok([sequence, &algorithm, bits, key].concat())
}

fn parse(text: &str) -> Result<Vec<Pair>> {
    if text.len() != SIZE || !text.ends_with('\n') {
        return Err("unexpected signature fixture size or terminator".into());
    }
    let mut lines = text.split_terminator('\n');
    let mut pairs = Vec::with_capacity(ROWS.len());
    for (set, oid, pk_len, sig_len) in ROWS {
        let mut row = lines.next().ok_or("missing signature row")?.split(' ');
        if row.next() != Some(set) {
            return Err(format!("expected signature row for {set}").into());
        }
        let mut read = || -> Result<Sample> {
            let key = hex(row.next().ok_or("missing public key")?, pk_len)?;
            let signature = hex(row.next().ok_or("missing signature")?, sig_len)?;
            Ok(Sample {
                der: spki(oid, &key)?,
                signature,
            })
        };
        let samples = [read()?, read()?];
        let [left, right] = &samples;
        if row.next().is_some() || left.der == right.der {
            return Err(format!("extra field or repeated key for {set}").into());
        }
        pairs.push(Pair { set, samples });
    }
    if lines.next().is_some() {
        return Err("extra signature row".into());
    }
    Ok(pairs)
}

fn changed_amount() -> [u8; 114] {
    let mut body = transfer::fixture();
    body[98] ^= 1;
    body
}

// A failed CLI invocation can also exit with code 1. Accept only the signature
// failure diagnostic for this algorithm, with no other errors or warnings.
fn rejection_diagnostic(stderr: &[u8], set: &str) -> bool {
    if stderr.is_empty() {
        return true;
    }
    let Some(line) = std::str::from_utf8(stderr)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
    else {
        return false;
    };
    let Some((id, source)) = line.split_once(
        ":error:030000EA:digital envelope routines:EVP_DigestVerify:provider signature failure:",
    ) else {
        return false;
    };
    let Some((path, detail)) = source.split_once(':') else {
        return false;
    };
    let Some((number, algorithm)) = detail.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && path.ends_with("crypto/evp/m_sigver.c")
        && path.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        && number.parse::<u32>().is_ok_and(|n| n > 0)
        && (algorithm == format!("{set} digest_verify:")
            || algorithm == format!("{set} digest_verify:OpenSSL {set} implementation"))
}

#[derive(Debug)]
pub(super) struct InvalidTransferSignature;

impl std::fmt::Display for InvalidTransferSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid ML-DSA-65 transfer signature")
    }
}

impl std::error::Error for InvalidTransferSignature {}

enum Expect<'a> {
    Version,
    Der(&'a [u8]),
    Digest(&'a [u8; 32]),
    Valid,
    Transfer,
    Invalid(&'a str),
}

impl Expect<'_> {
    fn output(&self) -> Option<&[u8]> {
        match self {
            Self::Version => None,
            Self::Der(der) => Some(der),
            Self::Digest(value) => Some(value.as_slice()),
            Self::Valid | Self::Transfer => Some(VALID),
            Self::Invalid(_) => Some(INVALID),
        }
    }

    fn check(&self, code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<()> {
        // A program or provider error must never count as a rejected signature.
        if matches!(self, Self::Transfer)
            && code == Some(1)
            && stdout == INVALID
            && rejection_diagnostic(stderr, "ML-DSA-65")
        {
            return Err(InvalidTransferSignature.into());
        }
        let (status, diagnostics_ok) = match self {
            Self::Invalid(set) => (1, rejection_diagnostic(stderr, set)),
            _ => (0, stderr.is_empty()),
        };
        if code != Some(status) {
            return Err(format!("expected OpenSSL exit code {status}, got {code:?}").into());
        }
        if !diagnostics_ok {
            return Err("unexpected OpenSSL diagnostic".into());
        }
        if self.output().is_some_and(|wanted| stdout != wanted) {
            return Err("unexpected OpenSSL output".into());
        }
        Ok(())
    }
}

struct OpenSsl<'a> {
    binary: PathBuf,
    dir: &'a Path,
}

fn read_output(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit + 1);
    File::open(path)?
        .take(u64::try_from(limit + 1)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("excess OpenSSL output".into());
    }
    Ok(bytes)
}

impl<'a> OpenSsl<'a> {
    fn open(dir: &'a Path) -> Result<(Self, String)> {
        let tool = Self {
            binary: binary()?,
            dir,
        };
        let output = tool.invoke(Command::new(&tool.binary).arg("version"), Expect::Version)?;
        Ok((tool, supported(&output)?.to_owned()))
    }

    fn invoke(&self, command: &mut Command, expected: Expect<'_>) -> Result<Vec<u8>> {
        // Keep binary output separate from diagnostics, without two blocking pipes.
        let stdout = self.dir.join("stdout");
        let stderr = self.dir.join("stderr");
        let status = command
            .stdin(Stdio::null())
            .stdout(File::create(&stdout)?)
            .stderr(File::create(&stderr)?)
            .status()
            .map_err(|e| format!("launch {:?}: {e}", self.binary))?;
        let text = read_output(&stdout, expected.output().map_or(512, <[u8]>::len))?;
        expected.check(status.code(), &text, &read_output(&stderr, 2048)?)?;
        Ok(text)
    }

    fn verify(&self, public: &Path, body: &str, context: &str, expected: Expect<'_>) -> Result<()> {
        self.invoke(
            Command::new(&self.binary)
                .args(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey"])
                .arg(public)
                .args(["-keyform", "DER", "-pkeyopt", context, "-in"])
                .arg(self.dir.join(body))
                .arg("-sigfile")
                .arg(self.dir.join("sig.bin")),
            expected,
        )?;
        Ok(())
    }

    fn replay(&self, set: &str, signer: &Sample, other: &Sample) -> Result<()> {
        let key = self.dir.join("pk.der");
        let wrong_key = self.dir.join("other.der");
        let signature = self.dir.join("sig.bin");
        fs::write(&key, &signer.der)?;
        fs::write(&wrong_key, &other.der)?;
        fs::write(&signature, &signer.signature)?;
        self.invoke(
            Command::new(&self.binary)
                .args(["pkey", "-pubin", "-inform", "DER", "-in"])
                .arg(&key)
                .args(["-pubout", "-outform", "DER"]),
            Expect::Der(&signer.der),
        )
        .map_err(|e| format!("DER round trip: {e}"))?;

        self.verify(&key, "body.bin", CONTEXT, Expect::Valid)
            .map_err(|e| format!("original: {e}"))?;
        self.verify(&wrong_key, "body.bin", CONTEXT, Expect::Invalid(set))
            .map_err(|e| format!("other public key: {e}"))?;
        self.verify(&key, "changed.bin", CONTEXT, Expect::Invalid(set))
            .map_err(|e| format!("changed amount: {e}"))?;
        self.verify(&key, "body.bin", WRONG_CONTEXT, Expect::Invalid(set))
            .map_err(|e| format!("changed context: {e}"))?;
        Ok(())
    }
}

/// Only the independently pinned H74 key can verify the public transfer stream.
pub(super) struct TransferVerifier<'a>(OpenSsl<'a>);

impl<'a> TransferVerifier<'a> {
    pub(super) fn open(dir: &'a Path, der: &[u8; 1974]) -> Result<Self> {
        let (tool, _) = OpenSsl::open(dir)?;
        let key = dir.join("pk.der");
        fs::write(&key, der)?;
        tool.invoke(
            Command::new(&tool.binary)
                .args(["dgst", "-sha3-256", "-binary"])
                .arg(&key),
            Expect::Digest(&crate::history_vectors::PIN),
        )
        .map_err(|e| format!("transfer public key pin: {e}"))?;
        Ok(Self(tool))
    }

    pub(super) fn verify(&self, body: &[u8; 114], signature: &[u8; 3309]) -> Result<()> {
        let dir = self.0.dir;
        fs::write(dir.join("body.bin"), body)?;
        fs::write(dir.join("sig.bin"), signature)?;
        self.0
            .verify(&dir.join("pk.der"), "body.bin", CONTEXT, Expect::Transfer)
    }

    pub(super) fn replay_corpus(&self, corpus: &crate::history_vectors::Corpus) -> Result<()> {
        let public = self.0.dir.join("pk.der");
        for i in 0..7 {
            let (body, signature) = corpus.item(i)?;
            self.verify(body, signature)?;
            self.0.verify(
                &public,
                "body.bin",
                WRONG_CONTEXT,
                Expect::Invalid("ML-DSA-65"),
            )?;
            let (next, _) = corpus.item((i + 1) % 7)?;
            fs::write(self.0.dir.join("changed.bin"), next)?;
            self.0.verify(
                &public,
                "changed.bin",
                CONTEXT,
                Expect::Invalid("ML-DSA-65"),
            )?;
        }
        Ok(())
    }
}

pub(super) fn run() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    crate::interop::exact_test("verification::spki::tests::all_frozen_signatures")?;
    let pairs = parse(&read_fixture(FILE, SIZE)?)?;
    let dir = Scratch::new()?;
    let (tool, version) = OpenSsl::open(dir.path())?;
    fs::write(tool.dir.join("body.bin"), transfer::fixture())?;
    fs::write(tool.dir.join("changed.bin"), changed_amount())?;
    let mut count = 0;
    for pair in pairs {
        let [a, b] = &pair.samples;
        for (mode, signer, other) in [("default", a, b), ("deterministic", b, a)] {
            tool.replay(pair.set, signer, other)
                .map_err(|e| format!("{} {mode}: {e}", pair.set))?;
            count += 1;
        }
    }
    writeln!(
        io::stdout().lock(),
        "OpenSSL {version}: {count} signature keys round-tripped, {count} signatures verified, {} altered inputs rejected",
        3 * count
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/vectors/transfer-signatures.txt");

    #[test]
    fn transfer_errors_are_not_rejections() -> Result<()> {
        Expect::Transfer.check(Some(0), VALID, b"")?;
        let rejected = |code, output: &[u8], diagnostic: &[u8]| {
            Expect::Transfer
                .check(code, output, diagnostic)
                .is_err_and(|e| e.is::<InvalidTransferSignature>())
        };
        assert!(rejected(Some(1), INVALID, b""));
        assert!(!rejected(None, INVALID, b""));
        assert!(!rejected(Some(2), INVALID, b""));
        assert!(!rejected(Some(1), b"", b""));
        assert!(!rejected(Some(1), INVALID, b"provider error\n"));
        assert!(
            Expect::Digest(&[0; 32])
                .check(Some(0), &[1; 32], b"")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn frozen_signature_rows() -> Result<()> {
        let pairs = parse(FIXTURE)?;
        assert_eq!(pairs.len(), 15);
        let lengths = [
            1334, 1974, 2614, 50, 50, 66, 66, 82, 82, 50, 50, 66, 66, 82, 82,
        ];
        for ((pair, len), suffix) in pairs.iter().zip(lengths).zip(17..=31) {
            let [a, b] = &pair.samples;
            assert_ne!(a.der, b.der);
            assert_ne!(a.signature, b.signature);
            for sample in &pair.samples {
                assert_eq!(sample.der.len(), len);
                let index = if len > 82 { 16 } else { 14 };
                assert_eq!(sample.der.get(index), Some(&suffix));
            }
        }
        let [first, second] = &pairs.first().ok_or("missing ML-DSA")?.samples;
        assert!(
            first
                .der
                .get(22..)
                .is_some_and(|s| s.starts_with(&[0xfe, 0x3f, 0x37, 0x53]))
        );
        assert!(first.signature.starts_with(&[0x46, 0x61, 0x85, 0x95]));
        assert!(second.signature.starts_with(&[0x7c, 0xab, 0xcd, 0x47]));
        let [_, last] = &pairs.last().ok_or("missing SLH-DSA")?.samples;
        assert!(last.signature.starts_with(&[0x35, 0x6a, 0x81, 0x1b]));
        assert_eq!(last.signature.len(), 49_856);
        Ok(())
    }

    #[test]
    fn rejects_bad_signature_rows() -> Result<()> {
        let mut fields = FIXTURE.split(' ');
        let first = fields.nth(1).ok_or("missing first key")?;
        let other = fields.nth(1).ok_or("missing second key")?;
        assert!(parse(FIXTURE.trim_end()).is_err());
        assert!(parse(&format!("{FIXTURE}\n")).is_err());
        for (needle, replacement) in [
            ("ML-DSA-44 ", "ML-DSA-65 "),
            ("ML-DSA-44 ", "ML-DSA-44\t"),
            ("fe3f3753", "Fe3f3753"),
            ("46618595", "4661859 "),
            ("7cabcd47", "7cabcd4g"),
            ("\n", " "),
            (other, first),
        ] {
            let bad = FIXTURE.replacen(needle, replacement, 1);
            assert_eq!(bad.len(), SIZE);
            assert!(parse(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn strict_replay_status() -> Result<()> {
        let diagnostic = b"80DDB1F001000000:error:030000EA:digital envelope routines:\
            EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:781:\
            ML-DSA-44 digest_verify:\n";
        let slh_diagnostic = b"80DDB1F001000000:error:030000EA:digital envelope routines:\
            EVP_DigestVerify:provider signature failure:crypto/evp/m_sigver.c:570:\
            SLH-DSA-SHA2-128s digest_verify:OpenSSL SLH-DSA-SHA2-128s implementation\n";
        let reject = Expect::Invalid("ML-DSA-44");
        reject.check(Some(1), INVALID, b"")?;
        reject.check(Some(1), INVALID, diagnostic)?;
        Expect::Invalid("SLH-DSA-SHA2-128s").check(Some(1), INVALID, slh_diagnostic)?;
        Expect::Valid.check(Some(0), VALID, b"")?;
        for code in [None, Some(0), Some(2)] {
            assert!(reject.check(code, INVALID, b"").is_err());
        }
        assert!(reject.check(Some(1), VALID, b"").is_err());
        assert!(reject.check(Some(1), b"", b"").is_err());
        assert!(reject.check(Some(1), INVALID, b"read error\n").is_err());
        assert!(
            reject
                .check(Some(1), INVALID, &diagnostic.repeat(2))
                .is_err()
        );
        assert!(
            Expect::Invalid("ML-DSA-65")
                .check(Some(1), INVALID, diagnostic)
                .is_err()
        );
        assert!(Expect::Valid.check(Some(0), VALID, diagnostic).is_err());
        assert!(Expect::Valid.check(Some(1), INVALID, b"").is_err());
        let dir = Scratch::new()?;
        let path = dir.path().join("output");
        fs::write(&path, VALID)?;
        assert_eq!(read_output(&path, VALID.len())?, VALID);
        assert!(read_output(&path, VALID.len() - 1).is_err());
        Ok(())
    }

    #[test]
    fn spki_and_message_bytes() -> Result<()> {
        for (suffix, len, prefix) in [
            (17, 1312, "30820532300b06096086480165030403110382052100"),
            (18, 1952, "308207b2300b0609608648016503040312038207a100"),
            (19, 2592, "30820a32300b060960864801650304031303820a2100"),
            (20, 32, "3030300b0609608648016503040314032100"),
            (28, 48, "3040300b060960864801650304031c033100"),
            (31, 64, "3050300b060960864801650304031f034100"),
        ] {
            let key = vec![0x5a; len];
            let mut expected = hex(prefix, prefix.len() / 2)?;
            expected.extend(&key);
            assert_eq!(spki(suffix, &key)?, expected);
            let der = Expect::Der(&expected);
            der.check(Some(0), &expected, b"")?;
            assert!(der.check(Some(0), &key, b"").is_err());
            let mut changed = expected.clone();
            *changed.last_mut().ok_or("missing final key byte")? ^= 1;
            assert!(der.check(Some(0), &changed, b"").is_err());
        }
        assert!(spki(19, &[0; 2602]).is_err());
        let body = transfer::fixture();
        let changed = changed_amount();
        assert_eq!(body.get(..98), changed.get(..98));
        assert_eq!(
            changed.get(98..),
            Some([1251_u64.to_le_bytes(), 7_u64.to_le_bytes()].as_flattened())
        );
        assert_eq!(body.get(98), Some(&0xe2));
        assert_eq!(CONTEXT, "context-string:QGX/TX/v1");
        assert_eq!(WRONG_CONTEXT, "context-string:QGX/TX/v2");
        Ok(())
    }
}
