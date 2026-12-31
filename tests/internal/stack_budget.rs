//! S100. Check state objects and a fixed host stack request independently.

extern crate std;

use super::{
    decode_hex,
    transfer_signatures::{CONTEXT, samples, transfer},
};
use crate::{
    poly::{MlDsa::*, mldsa::verify as ml},
    slh::{Shape::*, SlhDsa::*, verify as slh},
    verification::{Error, Key, KeySlot, Scheme, document::Document},
};
use Scheme::{Ml, Slh};
use core::mem::size_of;
use std::{io::Write, thread};

type Check = Result<(), &'static str>;
const STACK: usize = 512 * 1024;

fn sizes() -> [usize; 3] {
    [
        size_of::<ml::Verification<'_>>(),
        size_of::<slh::Verification<'_>>(),
        size_of::<Document<'_, '_>>(),
    ]
}

#[test]
fn verification_state_limits() {
    let [ml, slh, doc] = sizes();
    // Each engine can hold a full Keccak state. The outer document also
    // carries its own SHA3-256 instance, independent of the active engine.
    assert!((200..=512).contains(&ml));
    assert!((200..=512).contains(&slh));
    assert!((400..=1024).contains(&doc));
    assert!(doc >= ml.max(slh) + 200);
}

fn verify(
    scheme: Scheme,
    raw: &[u8],
    signature: &[u8],
    body: &[u8; 114],
    digest: &[u8; 32],
) -> Check {
    let key = Key {
        generation: 4,
        valid: 10..30,
        bytes: raw,
    };
    let mut slot = KeySlot::new(scheme, CONTEXT, key).map_err(|_| "registration")?;
    let mut doc = slot
        .begin_document(14, CONTEXT, signature, 114, 114)
        .map_err(|_| "valid start")?;
    for chunk in body.chunks(19) {
        doc.update(chunk).map_err(|_| "valid update")?;
    }
    let pending = doc.finish().map_err(|_| "valid finish")?;
    let mut copy = pending.readback();
    for chunk in body.chunks(17) {
        copy.update(chunk).map_err(|_| "readback update")?;
    }
    let read = copy.finish().map_err(|_| "readback finish")?;
    let accepted = read.accept(&mut slot, 15).map_err(|_| "accept")?;
    if accepted.digest() != digest || accepted.length() != 114 || accepted.generation() != 4 {
        return Err("wrong accepted document");
    }

    let mut changed = *body;
    changed[98] ^= 1;
    let mut bad = slot
        .begin_document(16, CONTEXT, signature, 114, 114)
        .map_err(|_| "changed message start")?;
    bad.update(&changed).map_err(|_| "changed message update")?;
    if bad.finish().err() != Some(Error::InvalidSignature) {
        return Err("changed message must fail at finish");
    }
    let (_, short) = signature.split_last().ok_or("empty signature")?;
    if slot.begin_document(17, CONTEXT, short, 114, 114).err() != Some(Error::InvalidSignature) {
        return Err("short signature must fail at start");
    }
    Ok(())
}

fn run<const K: usize, const S: usize>(row: usize, name: &str, scheme: Scheme) -> Check {
    let [sample, _] = samples::<K, S>(row, name)?;
    let body = transfer();
    let digest = decode_hex("591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c")?;
    // Borrow predecoded fixtures through the join. The worker never
    // constructs or takes ownership of a 49,856-byte signature array.
    thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                verify(scheme, &sample.key, &sample.signature, &body, &digest)
            })
            .map_err(|_| "create worker")?
            .join()
            .map_err(|_| "worker panicked")?
    })
}

#[test]
fn requested_thread_stack() -> Check {
    let mut count = 0;
    macro_rules! case {
        ($scheme:expr, $row:literal, $name:literal, $k:literal, $s:literal) => {{
            assert_eq!(count, $row);
            run::<$k, $s>($row, $name, $scheme)?;
            count += 1;
        }};
    }
    case!(Ml(Dsa44), 0, "ML-DSA-44", 1312, 2420);
    case!(Ml(Dsa65), 1, "ML-DSA-65", 1952, 3309);
    case!(Ml(Dsa87), 2, "ML-DSA-87", 2592, 4627);
    case!(Slh(Sha2(S128)), 3, "SLH-DSA-SHA2-128s", 32, 7856);
    case!(Slh(Sha2(F128)), 4, "SLH-DSA-SHA2-128f", 32, 17_088);
    case!(Slh(Sha2(S192)), 5, "SLH-DSA-SHA2-192s", 48, 16_224);
    case!(Slh(Sha2(F192)), 6, "SLH-DSA-SHA2-192f", 48, 35_664);
    case!(Slh(Sha2(S256)), 7, "SLH-DSA-SHA2-256s", 64, 29_792);
    case!(Slh(Sha2(F256)), 8, "SLH-DSA-SHA2-256f", 64, 49_856);
    case!(Slh(Shake(S128)), 9, "SLH-DSA-SHAKE-128s", 32, 7856);
    case!(Slh(Shake(F128)), 10, "SLH-DSA-SHAKE-128f", 32, 17_088);
    case!(Slh(Shake(S192)), 11, "SLH-DSA-SHAKE-192s", 48, 16_224);
    case!(Slh(Shake(F192)), 12, "SLH-DSA-SHAKE-192f", 48, 35_664);
    case!(Slh(Shake(S256)), 13, "SLH-DSA-SHAKE-256s", 64, 29_792);
    case!(Slh(Shake(F256)), 14, "SLH-DSA-SHAKE-256f", 64, 49_856);
    assert_eq!(count, 15);
    if std::env::var("QGENESIS_STACK_REPORT").as_deref() == Ok("1") {
        let [ml, slh, doc] = sizes();
        writeln!(
            std::io::stderr().lock(),
            "S100 {STACK} {count} {ml} {slh} {doc}"
        )
        .map_err(|_| "stack report")?;
    }
    Ok(())
}
