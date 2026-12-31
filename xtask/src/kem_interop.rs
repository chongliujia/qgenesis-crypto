//! Optional OpenSSL replay of public ML-KEM SPKI, H(ek) and matrix fixtures.

use crate::{
    Result,
    openssl::{binary, hex, read_fixture, supported},
    policy,
    scratch::Scratch,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const FILE: &str = "tests/vectors/mlkem-exchange.txt";
const SIZE: usize = 19_209;
const MATRIX_FILE: &str = "tests/vectors/mlkem-matrix.txt";
const MATRIX_SIZE: usize = 48_997;
const XOF_BYTES: usize = 840;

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
    xof_01: Vec<u8>,
}

struct Stream {
    coordinate: String,
    input: Vec<u8>,
    answer: Vec<u8>,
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
        let xof_01 = field(XOF_BYTES)?;
        if row.next().is_some() {
            return Err("extra ML-KEM field".into());
        }
        samples.push(Sample {
            set,
            der,
            digest,
            xof_01,
        });
    }
    if lines.next().is_some() {
        return Err("extra ML-KEM row".into());
    }
    Ok(samples)
}

fn matrix(text: &str, samples: &[Sample]) -> Result<Vec<Stream>> {
    if text.len() != MATRIX_SIZE || !text.ends_with('\n') || samples.len() != ROWS.len() {
        return Err("unexpected ML-KEM matrix fixture size, terminator or key count".into());
    }
    let mut lines = text.split_terminator('\n');
    let mut streams = Vec::with_capacity(29);
    for (sample, k) in samples.iter().zip([2_u8, 3, 4]) {
        // The fixed DER encoding ends with ek, whose final 32 bytes are rho.
        let rho = sample.der.last_chunk::<32>().ok_or("missing public seed")?;
        for i in 0..k {
            for j in 0..k {
                let coordinate = format!("{} {i} {j}", sample.set);
                let digits = lines
                    .next()
                    .and_then(|line| line.strip_prefix(coordinate.as_str()))
                    .and_then(|tail| tail.strip_prefix(' '))
                    .ok_or_else(|| format!("expected ML-KEM matrix row {coordinate}"))?;
                let answer = hex(digits, XOF_BYTES)?;
                if (i, j) == (0, 1) && answer != sample.xof_01 {
                    return Err(format!("inconsistent ML-KEM matrix row {coordinate}").into());
                }
                let mut input = Vec::with_capacity(34);
                input.extend_from_slice(rho);
                input.extend([i, j]);
                streams.push(Stream {
                    coordinate,
                    input,
                    answer,
                });
            }
        }
    }
    if lines.next().is_some() {
        return Err("extra ML-KEM matrix row".into());
    }
    Ok(streams)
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
    crate::interop::exact_test("poly::mlkem::exchange::public::tests::complete_public_inputs")?;
    let samples = parse(&read_fixture(FILE, SIZE)?)?;
    let streams = matrix(&read_fixture(MATRIX_FILE, MATRIX_SIZE)?, &samples)?;
    let dir = Scratch::new()?;
    let tool = OpenSsl {
        binary: binary()?,
        input: dir.path().join("input"),
    };
    let output = tool.invoke(&["version"], &[], None)?;
    let version = supported(&output)?;
    for sample in &samples {
        tool.replay(sample)
            .map_err(|e| format!("ML-KEM-{}: {e}", sample.set))?;
    }
    for stream in &streams {
        tool.invoke(
            &["dgst", "-shake128", "-xoflen", "840", "-binary"],
            &stream.input,
            Some(&stream.answer),
        )
        .map_err(|e| format!("ML-KEM matrix {}: {e}", stream.coordinate))?;
    }
    writeln!(
        io::stdout().lock(),
        "OpenSSL {version}: ML-KEM-512/768/1024 public checks, DER and H(ek) passed, {} SHAKE128 matrix streams matched",
        streams.len()
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/vectors/mlkem-exchange.txt");
    const MATRIX: &str = include_str!("../../tests/vectors/mlkem-matrix.txt");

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
    fn matrix_rows_are_strict() -> Result<()> {
        let samples = parse(FIXTURE)?;
        assert!(matrix(MATRIX, &[]).is_err());
        for bad in [
            MATRIX.trim_end().to_owned(),
            format!("{MATRIX}\n"),
            MATRIX.replacen("512 0 0", "768 0 0", 1),
            MATRIX.replacen("512 1 0", "512 0 1", 1),
            MATRIX.replacen("768 2 2", "768 3 2", 1),
            MATRIX.replacen("1024 3 3", "1024 3 4", 1),
            MATRIX.replacen("512 0 0", "512\t0 0", 1),
            MATRIX.replacen("512 0 0 3", "512 0 0  ", 1),
            MATRIX.replacen('a', "A", 1),
            MATRIX.replacen('0', "x", 1),
            MATRIX.replacen('\n', " ", 1),
            // Valid hex, wrong bytes for the existing (0, 1) exchange sample.
            MATRIX.replacen("512 0 1 5", "512 0 1 4", 1),
        ] {
            assert!(matrix(&bad, &samples).is_err());
        }
        Ok(())
    }

    #[test]
    fn matrix_inputs_and_answers() -> Result<()> {
        let streams = matrix(MATRIX, &parse(FIXTURE)?)?;
        assert_eq!(streams.len(), 29);
        // Independent byte offsets in the frozen keys and asymmetric indices.
        for (offset, label, input) in [
            (
                1,
                "512 0 1",
                "7c2b3bee3849055ef5b6a218fb4b5c3daa219450c416978f6a8afa83ddc2a1550001",
            ),
            (
                11,
                "768 2 1",
                "5ef062a2527e75dee7338c7c632f9018df235451b7ebe513f31e32201d6a7c7e0201",
            ),
            (
                28,
                "1024 3 3",
                "26efc0209495b788cfd1b94ca35744eabd08ac7f71db4c17c6c29dc640da03000303",
            ),
        ] {
            let stream = streams.get(offset).ok_or("missing matrix row")?;
            assert_eq!(stream.coordinate, label);
            assert_eq!(stream.input, hex(input, 34)?);
            assert_eq!(stream.answer.len(), 840);
        }
        let last = &streams.last().ok_or("missing last answer")?.answer;
        assert_eq!(last.last_chunk::<4>(), Some(&[0x82, 0x4c, 0xe5, 0x53]));
        let mut changed = last.clone();
        *changed.last_mut().ok_or("empty XOF")? ^= 1;
        assert!(check(Some(0), &changed, Some(last)).is_err());
        let swapped = &streams.get(2).ok_or("missing (1, 0)")?.answer;
        let expected = &streams.get(1).ok_or("missing (0, 1)")?.answer;
        assert!(check(Some(0), swapped, Some(expected)).is_err());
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
