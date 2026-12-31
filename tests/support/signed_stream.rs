//! T73. A stream of public transaction bodies and detached signatures.
//! The caller selects the scheme, authenticates each frame and bounds the stream.

extern crate std;

use std::io::{self, ErrorKind, Read, Write};

fn header<const S: usize>() -> io::Result<[u8; 4]> {
    // The 15 pure-mode schemes have nine distinct signature sizes. Even the
    // largest payload (49,970 bytes) fits u32. Never size a buffer from the wire.
    match S {
        2420 | 3309 | 4627 | 7856 | 17_088 | 16_224 | 35_664 | 29_792 | 49_856 => {
            let signature = u32::try_from(S).map_err(|_| ErrorKind::InvalidInput)?;
            Ok((114 + signature).to_be_bytes())
        }
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}

/// Only `Ok(true)` makes the buffers available for verification. On error,
/// discard both buffers and stop consuming the stream.
pub(crate) fn read_frame<const S: usize>(
    reader: &mut impl Read,
    body: &mut [u8; 114],
    signature: &mut [u8; S],
) -> io::Result<bool> {
    let expected = header::<S>()?;
    let mut actual = [0; 4];
    let [first, rest @ ..] = &mut actual;
    // Only EOF before the first byte is a clean end of stream.
    loop {
        match reader.read(core::slice::from_mut(first)) {
            Ok(0) => return Ok(false),
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    reader.read_exact(rest)?;
    if actual != expected {
        return Err(ErrorKind::InvalidData.into());
    }
    reader.read_exact(body)?;
    reader.read_exact(signature)?;
    Ok(true)
}

/// Write a single frame. The caller flushes and checks the enclosing stream.
pub(crate) fn write_frame<const S: usize>(
    writer: &mut impl Write,
    body: &[u8; 114],
    signature: &[u8; S],
) -> io::Result<()> {
    writer.write_all(&header::<S>()?)?;
    writer.write_all(body)?;
    writer.write_all(signature)
}
