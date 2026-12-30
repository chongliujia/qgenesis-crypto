//! Fixed public fixtures for a one-way byte stream, independent of the TLS provider.

use crate::Result;
use std::io::{self, IsTerminal, Read, Write};

const LENGTHS: [u16; 8] = [0, 1, 1434, 1435, 1500, 3309, 16380, 16381];
const MAX: usize = 16_381;

fn body(id: u8, size: u16) -> impl Iterator<Item = u8> {
    (0..=u8::MAX)
        .cycle()
        .take(usize::from(size))
        .map(move |j| j ^ id)
}

fn send(mut out: impl Write) -> Result<()> {
    for (id, size) in (0_u8..).zip(LENGTHS) {
        out.write_all(&u32::from(size).to_be_bytes())?;
        out.write_all(&body(id, size).collect::<Vec<_>>())?;
    }
    out.flush()?;
    Ok(())
}

fn check(mut input: impl Read) -> Result<usize> {
    let mut buf = [0; MAX];
    let mut total = 0;
    for (id, size) in (0_u8..).zip(LENGTHS) {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        if u32::from_be_bytes(header) != u32::from(size) {
            return Err(format!("frame {id}: wrong length").into());
        }
        let data = buf
            .get_mut(..usize::from(size))
            .ok_or("fixture too large")?;
        input.read_exact(data)?;
        if !data.iter().copied().eq(body(id, size)) {
            return Err(format!("frame {id}: wrong content").into());
        }
        total += header.len() + data.len();
    }
    if input.read(&mut [0])? != 0 {
        return Err("trailing data after last frame".into());
    }
    Ok(total)
}

pub(super) fn run(mode: &str) -> Result<()> {
    match mode {
        "send" if io::stdout().is_terminal() => {
            Err("redirect binary stdout to a pipe or file".into())
        }
        "send" => send(io::stdout().lock()),
        "check" => {
            let total = check(io::stdin().lock())?;
            writeln!(
                io::stdout().lock(),
                "frames={} bytes={total} ok",
                LENGTHS.len()
            )?;
            Ok(())
        }
        _ => Err("usage: cargo xtask frames <send|check>".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference() -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for (i, n) in [0_u32, 1, 1434, 1435, 1500, 3309, 16380, 16381]
            .into_iter()
            .enumerate()
        {
            bytes.extend(n.to_be_bytes());
            for offset in 0..n {
                bytes.push(u8::try_from(offset % 256)? ^ u8::try_from(i)?);
            }
        }
        Ok(bytes)
    }

    struct ShortWriter(Vec<u8>);

    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend(bytes.iter().take(3));
            Ok(bytes.len().min(3))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn split_and_coalesced_io() -> Result<()> {
        let expected = reference()?;
        let mut out = ShortWriter(Vec::new());
        send(&mut out)?;
        assert_eq!(out.0, expected);
        assert_eq!(check(expected.as_slice())?, 40_472);
        // Split a header, then the body, across distinct read calls.
        for n in [1, 3, 7, 8, 9, 10, 1460, 16_384, 40_471] {
            let (a, b) = expected.split_at(n);
            assert_eq!(check(a.chain(b))?, 40_472);
        }
        Ok(())
    }

    #[test]
    fn rejects_corruption_and_partial_io() -> Result<()> {
        let mut bytes = reference()?;
        for n in [0, 1, 3, 4, 8, 10, 1000, 40_471] {
            assert!(check(bytes.get(..n).ok_or("bad fixture")?).is_err());
        }
        bytes.push(0);
        assert!(check(bytes.as_slice()).is_err());
        bytes.pop();
        *bytes.last_mut().ok_or("empty fixture")? ^= 1;
        assert!(check(bytes.as_slice()).is_err());
        let mut huge: &[u8] = &[255, 255, 255, 255, 0];
        assert!(check(&mut huge).is_err());
        assert_eq!(huge, [0]);
        assert!(send(&mut [0_u8; 14][..]).is_err());
        assert!(run("invalid").is_err());
        Ok(())
    }
}
