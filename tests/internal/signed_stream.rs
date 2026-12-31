//! T73. Public signed frames. No sockets, private keys or external processes.

extern crate std;

use super::{
    decode_hex,
    signed_stream::{read_frame, write_frame},
    transfer_signatures::{CONTEXT, Sample, samples, transfer},
};
use crate::{
    poly::MlDsa::Dsa65,
    sha3::sha3_256,
    slh::{Shape::F256, SlhDsa::Shake},
    verification::{Error, Key, KeySlot, Scheme},
};
use std::{
    io::{self, ErrorKind, Read, Write},
    vec::Vec,
};

fn canonical<const S: usize>(header: [u8; 4]) -> io::Result<()> {
    let mut wire = Vec::new();
    let body = transfer();
    write_frame(&mut wire, &body, &[0x55; S])?;
    let (prefix, payload) = wire.split_at(4);
    let (message, sig) = payload.split_at(114);
    assert_eq!(prefix, header);
    assert_eq!(message, body);
    assert_eq!(sig, [0x55; S]);

    let mut source = wire.as_slice();
    let mut decoded = [0; 114];
    let mut signature = [0; S];
    assert!(read_frame(&mut source, &mut decoded, &mut signature)?);
    assert!(source.is_empty());
    assert_eq!(decoded, body);
    assert_eq!(signature, [0x55; S]);
    Ok(())
}

fn unsupported<const S: usize>() {
    let mut source = b"unchanged".as_slice();
    let mut output = Vec::new();
    let mut body = transfer();
    let mut signature = [1; S];
    assert_eq!(
        read_frame(&mut source, &mut body, &mut signature)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(source, b"unchanged");
    assert_eq!(
        write_frame(&mut output, &body, &signature)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    assert!(output.is_empty());
}

#[test]
fn canonical_lengths_and_early_rejection() -> io::Result<()> {
    canonical::<2420>([0, 0, 0x09, 0xe6])?;
    canonical::<3309>([0, 0, 0x0d, 0x5f])?;
    canonical::<4627>([0, 0, 0x12, 0x85])?;
    canonical::<7856>([0, 0, 0x1f, 0x22])?;
    canonical::<17_088>([0, 0, 0x43, 0x32])?;
    canonical::<16_224>([0, 0, 0x3f, 0xd2])?;
    canonical::<35_664>([0, 0, 0x8b, 0xc2])?;
    canonical::<29_792>([0, 0, 0x74, 0xd2])?;
    canonical::<49_856>([0, 0, 0xc3, 0x32])?;
    unsupported::<0>();
    unsupported::<3308>();
    unsupported::<49_857>();
    for size in [
        0_u32,
        114,
        2534,
        3309,
        3422,
        3424,
        3427,
        49_970,
        0x5f0d_0000,
        u32::MAX,
    ] {
        let mut wire = size.to_be_bytes().to_vec();
        wire.extend_from_slice(b"unread");
        let mut source = wire.as_slice();
        let mut body = [7; 114];
        let mut sig = [8; 3309];
        assert_eq!(
            read_frame(&mut source, &mut body, &mut sig)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidData)
        );
        assert_eq!(source, b"unread");
        assert_eq!(body, [7; 114]);
        assert_eq!(sig, [8; 3309]);
    }
    Ok(())
}

// Preserve fragment boundaries even if a single fragment spans different fields.
struct Segments<'a> {
    chunks: core::slice::Chunks<'a, u8>,
    current: &'a [u8],
    interrupt: bool,
}

impl<'a> Segments<'a> {
    fn new(input: &'a [u8], width: usize) -> Self {
        Self {
            chunks: input.chunks(width),
            current: &[],
            interrupt: true,
        }
    }
}

impl Read for Segments<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if !self.interrupt {
            return Err(ErrorKind::Interrupted.into());
        }
        if self.current.is_empty() {
            let Some(next) = self.chunks.next() else {
                return Ok(0);
            };
            self.current = next;
        }
        self.current.read(buf)
    }
}

#[derive(Default)]
struct ShortWriter {
    bytes: Vec<u8>,
    interrupted: bool,
}

impl Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        self.bytes.write(buf.split_at(3.min(buf.len())).0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }
}

#[test]
fn short_io_and_adjacent_frames() -> io::Result<()> {
    let mut writer = ShortWriter::default();
    let mut expected = Vec::new();
    for tag in [1, 2] {
        expected.extend([0, 0, 0x0d, 0x5f]);
        expected.extend([tag; 114]);
        expected.extend([tag + 10; 3309]);
        write_frame(&mut writer, &[tag; 114], &[tag + 10; 3309])?;
    }
    assert_eq!(writer.bytes, expected);
    for width in [
        1, 3, 117, 118, 1438, 1500, 3426, 3427, 3428, 3429, 3430, 6854,
    ] {
        let mut reader = Segments::new(&expected, width);
        let mut body = [0; 114];
        let mut signature = [0; 3309];
        for tag in [1, 2] {
            assert!(read_frame(&mut reader, &mut body, &mut signature)?);
            assert_eq!(body, [tag; 114]);
            assert_eq!(signature, [tag + 10; 3309]);
        }
        assert!(!read_frame(&mut reader, &mut body, &mut signature)?);
        assert_eq!(body, [2; 114]);
        assert_eq!(signature, [12; 3309]);
    }
    Ok(())
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::ConnectionReset.into())
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }
}

#[test]
fn truncation_and_transport_failures() -> io::Result<()> {
    let mut wire = Vec::new();
    wire.extend([0, 0, 0x0d, 0x5f]);
    wire.extend(transfer());
    wire.extend([9; 3309]);
    let mut body = [0; 114];
    let mut signature = [0; 3309];
    assert!(!read_frame(&mut io::empty(), &mut body, &mut signature)?);
    for cut in 1..wire.len() {
        let (mut input, _) = wire.split_at(cut);
        assert_eq!(
            read_frame(&mut input, &mut body, &mut signature)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::UnexpectedEof),
            "cut at {cut}"
        );
    }
    for cut in [0, 1, 3, 4, 117, 118, 119, 3426] {
        let (prefix, _) = wire.split_at(cut);
        let mut input = prefix.chain(Broken);
        assert_eq!(
            read_frame(&mut input, &mut body, &mut signature)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::ConnectionReset)
        );
        let mut output = [0; 3427];
        let (written, _) = output.split_at_mut(cut);
        assert_eq!(
            write_frame(&mut &mut *written, &transfer(), &[9; 3309])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::WriteZero)
        );
        assert_eq!(written, prefix);
    }
    assert_eq!(
        write_frame(&mut Broken, &transfer(), &[9; 3309])
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::BrokenPipe)
    );
    Ok(())
}

fn check_public<const K: usize, const S: usize>(
    scheme: Scheme,
    sample: &Sample<K, S>,
    digest: &str,
) -> io::Result<()> {
    let mut wire = Vec::new();
    write_frame(&mut wire, &transfer(), &sample.signature)?;
    assert_eq!(
        sha3_256(&wire),
        decode_hex::<32>(digest).map_err(io::Error::other)?
    );
    let key = Key {
        generation: 1,
        bytes: &sample.key,
        valid: 10..20,
    };
    let mut slot =
        KeySlot::new(scheme, CONTEXT, key).map_err(|_| io::Error::other("public key"))?;
    for width in [1, 1500, 16_384] {
        let mut reader = Segments::new(&wire, width);
        let mut body = [0; 114];
        let mut signature = [0; S];
        assert!(read_frame(&mut reader, &mut body, &mut signature)?);
        assert_eq!(body, transfer());
        assert_eq!(signature, sample.signature);
        let verified = slot
            .verify(10, CONTEXT, &body, &signature)
            .map_err(|_| io::Error::other("signature rejected"))?;
        assert_eq!(verified.message(), transfer());
        assert!(!read_frame(&mut reader, &mut body, &mut signature)?);
    }

    // Framing alone cannot detect a change to the signed amount.
    *wire
        .get_mut(4 + 98)
        .ok_or_else(|| io::Error::other("missing amount"))? ^= 1;
    let mut body = [0; 114];
    let mut signature = [0; S];
    assert!(read_frame(&mut wire.as_slice(), &mut body, &mut signature)?);
    assert_eq!(
        slot.verify(10, CONTEXT, &body, &signature).err(),
        Some(Error::InvalidSignature)
    );
    Ok(())
}

#[test]
fn fragmented_public_signatures() -> io::Result<()> {
    let [ml, _] = samples::<1952, 3309>(1, "ML-DSA-65").map_err(io::Error::other)?;
    check_public(
        Scheme::Ml(Dsa65),
        &ml,
        "5061597ea24568910dab87b74fe2e7e46bc6f922b9f05ed138c1524622964d77",
    )?;
    let [slh, _] = samples::<64, 49_856>(14, "SLH-DSA-SHAKE-256f").map_err(io::Error::other)?;
    check_public(
        Scheme::Slh(Shake(F256)),
        &slh,
        "78bf23583880f5c738d0845efe90aaae4bb107518f7cb8c246d25d3f967e01a0",
    )
}
