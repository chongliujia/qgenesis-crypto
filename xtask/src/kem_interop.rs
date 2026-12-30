//! Optional OpenSSL replay of the public ML-KEM SPKI and H(ek) fixtures.

use crate::{Result, policy, scratch::Scratch};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const FILE: &str = "tests/vectors/mlkem-exchange.txt";
const SIZE: usize = 19_209;

// The complete DER prefixes captured in tests/vectors/mlkem-exchange.md.
// Independent of the core encoder. Public key and ciphertext sizes are bytes.
const ROWS: [(&str, usize, usize, &str); 3] = [
    (
        "512",
        800,
        768,
        "30820332300b06096086480165030404010382032100",
    ),
    (
        "768",
        1184,
        1088,
        "308204b2300b0609608648016503040402038204a100",
    ),
    (
        "1024",
        1568,
        1568,
        "30820632300b06096086480165030404030382062100",
    ),
];

struct Sample {
    set: &'static str,
    der: Vec<u8>,
    digest: Vec<u8>,
}

fn hex(text: &str, bytes: usize) -> Result<Vec<u8>> {
    // All expected field sizes come from ROWS and are at most 1568.
    if text.len() != 2 * bytes
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid ML-KEM hex field".into());
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn parse(text: &str) -> Result<Vec<Sample>> {
    if text.len() != SIZE || !text.ends_with('\n') {
        return Err("unexpected ML-KEM fixture size or terminator".into());
    }
    let mut lines = text.split_terminator('\n');
    let mut samples = Vec::new();
    for (set, key_len, ct_len, prefix) in ROWS {
        let mut row = lines.next().ok_or("missing ML-KEM row")?.split(' ');
        if row.next() != Some(set) {
            return Err("unexpected ML-KEM parameter set".into());
        }
        let mut field = |n| hex(row.next().ok_or("missing ML-KEM field")?, n);
        let mut der = hex(prefix, 22)?;
        der.extend(field(key_len)?);
        let digest = field(32)?;
        field(ct_len)?;
        field(840)?;
        if row.next().is_some() {
            return Err("extra ML-KEM field".into());
        }
        samples.push(Sample { set, der, digest });
    }
    if lines.next().is_some() {
        return Err("extra ML-KEM row".into());
    }
    Ok(samples)
}

fn supported(bytes: &[u8]) -> Result<&str> {
    let line = std::str::from_utf8(bytes)?
        .strip_suffix('\n')
        .ok_or("missing version LF")?;
    let mut words = line.split_ascii_whitespace();
    if words.next() != Some("OpenSSL") || !line.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err("expected an OpenSSL version line".into());
    }
    let version = words.next().ok_or("missing OpenSSL version")?;
    let mut parts = version.split('.');
    let mut number =
        || -> Result<u32> { Ok(parts.next().ok_or("missing version component")?.parse()?) };
    let release = (number()?, number()?, number()?);
    if parts.next().is_some() || release < (3, 5, 0) {
        return Err("ML-KEM replay requires OpenSSL 3.5 or later".into());
    }
    Ok(version)
}

fn check(code: Option<i32>, bytes: &[u8], expected: Option<&[u8]>) -> Result<()> {
    if code != Some(0) {
        return Err(format!("OpenSSL failed with status {code:?}").into());
    }
    if let Some(want) = expected {
        if bytes.len() != want.len() {
            return Err(format!("expected {} bytes, received {}", want.len(), bytes.len()).into());
        }
        if bytes != want {
            return Err("OpenSSL output mismatch".into());
        }
    }
    Ok(())
}

struct OpenSsl {
    binary: PathBuf,
    input: PathBuf,
}

impl OpenSsl {
    fn invoke(&self, args: &[&str], input: &[u8], expected: Option<&[u8]>) -> Result<Vec<u8>> {
        fs::write(&self.input, input)?;
        let mut child = Command::new(&self.binary)
            .args(args)
            .stdin(File::open(&self.input)?)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("launch {:?}: {e}", self.binary))?;
        let limit = expected.map_or(512, <[u8]>::len);
        let mut bytes = Vec::with_capacity(limit + 1);
        let read = child
            .stdout
            .take()
            .ok_or("missing OpenSSL stdout")?
            .take(u64::try_from(limit + 1)?)
            .read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > limit {
            let _ = child.kill();
        }
        let status = child.wait()?;
        read?;
        if bytes.len() > limit {
            return Err("excess OpenSSL output".into());
        }
        check(status.code(), &bytes, expected)?;
        Ok(bytes)
    }

    fn replay(&self, sample: &Sample) -> Result<()> {
        let der = sample.der.as_slice();
        self.invoke(
            &["pkey", "-pubin", "-inform", "DER", "-pubcheck", "-noout"],
            der,
            Some(b"Key is valid\n"),
        )
        .map_err(|e| format!("public check: {e}"))?;
        self.invoke(
            &[
                "pkey", "-pubin", "-inform", "DER", "-pubout", "-outform", "DER",
            ],
            der,
            Some(der),
        )
        .map_err(|e| format!("DER round trip: {e}"))?;
        let ek = der.get(22..).ok_or("missing public key")?;
        self.invoke(&["dgst", "-sha3-256", "-binary"], ek, Some(&sample.digest))
            .map_err(|e| format!("H(ek): {e}"))?;
        Ok(())
    }
}

pub(super) fn run() -> Result<()> {
    policy::check_vectors(Path::new("."))?;
    crate::interop::exact_test("poly::mlkem::spki::tests::frozen_public_keys")?;
    let mut text = String::new();
    File::open(FILE)?
        .take(u64::try_from(SIZE + 1)?)
        .read_to_string(&mut text)?;
    let samples = parse(&text)?;
    let dir = Scratch::new()?;
    let tool = OpenSsl {
        binary: match env::var_os("OPENSSL_DIR") {
            Some(root) if root.is_empty() => return Err("empty OPENSSL_DIR".into()),
            Some(root) => PathBuf::from(root).join("bin/openssl"),
            None => PathBuf::from("openssl"),
        },
        input: dir.path().join("input"),
    };
    let output = tool.invoke(&["version"], &[], None)?;
    let version = supported(&output)?;
    for sample in &samples {
        tool.replay(sample)
            .map_err(|e| format!("ML-KEM-{}: {e}", sample.set))?;
    }
    writeln!(
        io::stdout().lock(),
        "OpenSSL {version}: ML-KEM-512/768/1024 public checks, DER and H(ek) passed"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/vectors/mlkem-exchange.txt");

    #[test]
    fn frozen_rows_are_strict() -> Result<()> {
        let samples = parse(FIXTURE)?;
        assert_eq!(samples.len(), 3);
        for (sample, (set, len)) in
            samples
                .iter()
                .zip([("512", 822), ("768", 1206), ("1024", 1590)])
        {
            assert_eq!(sample.set, set);
            assert_eq!(sample.der.len(), len);
            assert_eq!(sample.digest.len(), 32);
        }
        for bad in [
            FIXTURE.trim_end().to_owned(),
            format!("{FIXTURE}\n"),
            FIXTURE.replacen("512 ", "768 ", 1),
            FIXTURE.replacen("512 ", "512\t", 1),
            FIXTURE.replacen('a', "A", 1),
            FIXTURE.replacen('0', " ", 1),
            FIXTURE.replacen('\n', " ", 1),
        ] {
            assert!(parse(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_failed_or_wrong_outputs() {
        let expected = Some(&b"abc"[..]);
        assert!(check(Some(0), b"abc", expected).is_ok());
        assert!(check(Some(1), b"abc", expected).is_err());
        assert!(check(None, b"abc", expected).is_err());
        for bytes in [&b""[..], b"ab", b"abd", b"abcd"] {
            assert!(check(Some(0), bytes, expected).is_err());
        }
    }

    #[test]
    fn requires_supported_openssl() -> Result<()> {
        assert_eq!(supported(b"OpenSSL 3.5.0 example\n")?, "3.5.0");
        assert_eq!(supported(b"OpenSSL 4.0.1\n")?, "4.0.1");
        for bad in [
            "",
            "LibreSSL 3.9.1\n",
            "OpenSSL 3.4.99\n",
            "OpenSSL 3.5\n",
            "OpenSSL 3.x.9\n",
            "OpenSSL 3.5.0\nextra\n",
        ] {
            assert!(supported(bad.as_bytes()).is_err());
        }
        Ok(())
    }
}
