//! Bounded public fixtures and OpenSSL version checks shared by both replays.

use crate::Result;
use std::{env, fs::File, io::Read, path::PathBuf};

pub(super) fn binary() -> Result<PathBuf> {
    match env::var_os("OPENSSL_DIR") {
        Some(root) if root.is_empty() => Err("empty OPENSSL_DIR".into()),
        Some(root) => Ok(PathBuf::from(root).join("bin/openssl")),
        None => Ok(PathBuf::from("openssl")),
    }
}

pub(super) fn read_fixture(path: &str, size: usize) -> Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(u64::try_from(size + 1)?)
        .read_to_string(&mut text)?;
    Ok(text)
}

pub(super) fn hex(text: &str, bytes: usize) -> Result<Vec<u8>> {
    // All expected field sizes are fixed by the fixtures and at most 49,856.
    if text.len() != 2 * bytes
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid lowercase hex field".into());
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

pub(super) fn supported(bytes: &[u8]) -> Result<&str> {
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
        return Err("replay requires OpenSSL 3.5 or later".into());
    }
    Ok(version)
}
