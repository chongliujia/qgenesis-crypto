//! P68. Public data from the independent OpenSSL exchange and SHAKE streams.

use super::*;
use crate::{
    poly::{
        mlkem::{
            preflight::KeyInput,
            recipient::{self, Record, Route, Slot},
        },
        ntt::matrix::MlKem,
    },
    tests::decode_hex,
};

type Check<T = ()> = Result<T, &'static str>;
const KEYS: &str = include_str!("../vectors/mlkem-exchange.txt");
const STREAMS: &str = include_str!("../vectors/mlkem-matrix.txt");
const GENERATION: Generation = Generation {
    provider: 9,
    process: 4,
};

fn route(set: MlKem) -> Route<'static> {
    Route {
        id: b"bob",
        purpose: b"file",
        set,
    }
}

fn register(set: MlKem, pin: [u8; 32]) -> Check<Slot<'static>> {
    Slot::new(
        route(set),
        Record {
            revision: 1,
            hash: pin,
            valid: 10..100,
            fresh_until: 90,
        },
    )
    .map_err(|_| "registration")
}

fn fixture<const N: usize>(n: usize) -> Check<([u8; N], [u8; 32])> {
    let mut words = KEYS.lines().nth(n).ok_or("fixture")?.split(' ').skip(1);
    Ok((
        decode_hex(words.next().ok_or("key")?)?,
        decode_hex(words.next().ok_or("digest")?)?,
    ))
}

// Read twelve individual bits. No call to the production unpacker or XOF.
fn independent(wire: &[u8], discard: bool) -> Check<[u16; 256]> {
    let mut bits = wire.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1));
    let mut out = [0; 256];
    for slot in &mut out {
        loop {
            let mut v = 0;
            for bit in 0..12 {
                v += u16::from(bits.next().ok_or("incomplete sample")?) << bit;
            }
            if !discard || v < 3329 {
                *slot = v;
                break;
            }
        }
    }
    Ok(out)
}

fn verify_rows(
    view: &Expanded<'_>,
    k: usize,
    label: &str,
    raw: &[u8],
    streams: &mut core::str::Lines<'_>,
) -> Check {
    for i in 0..k {
        let bytes = raw.get(i * 384..(i + 1) * 384).ok_or("short vector")?;
        assert_eq!(view.t_hat(i), Some(&independent(bytes, false)?));
        for j in 0..k {
            let line = streams.next().ok_or("missing row")?;
            let digits = line
                .strip_prefix(std::format!("{label} {i} {j} ").as_str())
                .ok_or("matrix order")?;
            let xof = decode_hex::<840>(digits)?;
            assert_eq!(
                view.transposed(i, j),
                Some(&independent(&xof, true)?),
                "{label}/{i}/{j}"
            );
        }
    }
    for invalid in [k, usize::MAX] {
        assert_eq!(view.t_hat(invalid), None);
        assert_eq!(view.transposed(0, invalid), None);
        assert_eq!(view.transposed(invalid, 0), None);
    }
    Ok(())
}

extern crate std;

fn replay<const N: usize>(
    set: MlKem,
    label: &str,
    k: usize,
    prefix: &str,
    streams: &mut core::str::Lines<'_>,
) -> Check {
    let (raw, pin) = fixture::<N>(k - 2)?;
    let mut slot = register(set, pin)?;
    let mut der = [0; 1590];
    let wire = der.get_mut(..22 + N).ok_or("der length")?;
    let (header, key) = wire.split_first_chunk_mut::<22>().ok_or("der header")?;
    *header = decode_hex(prefix)?;
    key.copy_from_slice(&raw);
    let mut storage = [const { PublicRow::EMPTY }; 20];
    let mut source = Source::initialized(GENERATION, k * 64, 2, 64);
    let mut calls = 0;
    let mut second = streams.clone();
    for (key, rows) in [
        (KeyInput::Raw(&raw), &mut *streams),
        (KeyInput::Spki(wire), &mut second),
    ] {
        let count = k + k * k;
        let cells = storage.get_mut(..count).ok_or("cache")?;
        for cell in &mut *cells {
            cell.0.fill(u16::MAX);
        }
        let checked = slot
            .preflight(11, route(set), key, set.sizes().ciphertext, 32)
            .map_err(|_| "preflight")?;
        let ready = checked
            .prepare_public(
                Resources {
                    workspace_bytes: 65536,
                    workspace_alignment: 8,
                    rows: cells,
                },
                GENERATION,
                Some(&mut source),
                |field, width| {
                    calls += 1;
                    assert_eq!((field, width), (Field::KemM, 32));
                    Some(32)
                },
            )
            .map_err(|_| "public preparation")?;
        assert_eq!(ready.hash(), &pin);
        verify_rows(&ready, k, label, &raw, rows)?;
    }
    assert_eq!(calls, 2);
    Ok(())
}

#[test]
fn complete_public_inputs() -> Check {
    assert_eq!(core::mem::size_of::<PublicRow>(), 512);
    let mut streams = STREAMS.lines();
    replay::<800>(
        MlKem::Kem512,
        "512",
        2,
        "30820332300b06096086480165030404010382032100",
        &mut streams,
    )?;
    replay::<1184>(
        MlKem::Kem768,
        "768",
        3,
        "308204b2300b0609608648016503040402038204a100",
        &mut streams,
    )?;
    replay::<1568>(
        MlKem::Kem1024,
        "1024",
        4,
        "30820632300b06096086480165030404030382062100",
        &mut streams,
    )?;
    assert_eq!(streams.next(), None);
    Ok(())
}

fn resources(rows: &mut [PublicRow]) -> Resources<'_> {
    Resources {
        rows,
        workspace_bytes: 25368,
        workspace_alignment: 8,
    }
}

#[test]
fn workspace_and_cache_precede_requests() -> Check {
    let (raw, pin) = fixture::<1184>(1)?;
    let set = MlKem::Kem768;
    let mut slot = register(set, pin)?;
    let mut storage = [const { PublicRow([0xffff; 256]) }; 13];
    let mut calls = 0;
    let mut source = Source::initialized(GENERATION, 192, 1, 32);
    for (len, bytes, alignment, expected) in [
        (11, 0, 1, Error::Workspace(workspace::Error::Alignment)),
        (11, 25367, 8, Error::Workspace(workspace::Error::Capacity)),
        (11, 25368, 8, Error::Rows),
        (13, 25368, 8, Error::Rows),
    ] {
        let checked = slot
            .preflight(20, route(set), KeyInput::Raw(&raw), 1088, 32)
            .map_err(|_| "preflight")?;
        let rows = storage.get_mut(..len).ok_or("cache")?;
        let request = Resources {
            rows,
            workspace_bytes: bytes,
            workspace_alignment: alignment,
        };
        let failed = checked.prepare_public(request, GENERATION, Some(&mut source), |_, n| {
            calls += 1;
            Some(n)
        });
        assert_eq!(failed.err(), Some(expected));
        assert!(storage.iter().all(|r| r.0 == [0xffff; 256]));
    }
    assert_eq!(calls, 0);
    assert_eq!(
        slot.preflight(19, route(set), KeyInput::Raw(&raw), 1088, 32)
            .err(),
        Some(recipient::Error::ClockRollback)
    );
    Ok(())
}

#[test]
fn interrupted_expansion_and_reuse() -> Check {
    let (raw, pin) = fixture::<1184>(1)?;
    let set = MlKem::Kem768;
    let mut slot = register(set, pin)?;
    let mut storage = [const { PublicRow::EMPTY }; 12];
    let mut calls = 0;
    let mut source = Source::initialized(GENERATION, 192, 1, 32);
    for stop in 0..9 {
        let checked = slot
            .preflight(21, route(set), KeyInput::Raw(&raw), 1088, 32)
            .map_err(|_| "preflight")?;
        let mut entries = 0;
        let failed = checked.prepare_with(
            resources(&mut storage),
            (GENERATION, Some(&mut source)),
            |_, n| {
                calls += 1;
                Some(n)
            },
            |_, i, j| {
                assert_eq!(i * 3 + j, entries);
                entries += 1;
                if entries == stop + 1 {
                    Err(SampleError::Limit)
                } else {
                    Ok([3328; 256])
                }
            },
        );
        assert_eq!(failed.err(), Some(Error::Sample(SampleError::Limit)));
        assert_eq!(entries, stop + 1);
    }
    assert_eq!(calls, 0);
    let checked = slot
        .preflight(22, route(set), KeyInput::Raw(&raw), 1088, 32)
        .map_err(|_| "preflight")?;
    let ready = checked
        .prepare_public(
            resources(&mut storage),
            GENERATION,
            Some(&mut source),
            |_, n| {
                calls += 1;
                Some(n)
            },
        )
        .map_err(|_| "replay")?;
    assert_eq!(calls, 1);
    let mut streams = STREAMS.lines();
    let _ = streams.nth(3).ok_or("512 rows")?;
    verify_rows(&ready, 3, "768", &raw, &mut streams)
}

#[test]
fn source_failures_withhold_view() -> Check {
    let (raw, pin) = fixture::<1184>(1)?;
    let set = MlKem::Kem768;
    let mut slot = register(set, pin)?;
    let mut storage = [const { PublicRow::EMPTY }; 12];
    let mut source = Source::initialized(GENERATION, 192, 1, 32);
    let mut calls = 0;
    let mut short = Source::initialized(GENERATION, 192, 1, 31);
    let mut weak = Source::initialized(GENERATION, 191, 1, 32);
    for (provider, expected) in [
        (None, readiness::Error::Unavailable),
        (Some(&mut short), readiness::Error::Budget),
        (
            Some(&mut weak),
            readiness::Error::Plan(crate::requests::Error::Strength),
        ),
    ] {
        let checked = slot
            .preflight(23, route(set), KeyInput::Raw(&raw), 1088, 32)
            .map_err(|_| "preflight")?;
        let failed =
            checked.prepare_public(resources(&mut storage), GENERATION, provider, |_, n| {
                calls += 1;
                Some(n)
            });
        assert_eq!(failed.err(), Some(Error::Source(expected)));
    }
    assert_eq!(calls, 0);
    for expected in [
        readiness::Error::Plan(crate::requests::Error::Count),
        readiness::Error::Unavailable,
    ] {
        let checked = slot
            .preflight(23, route(set), KeyInput::Raw(&raw), 1088, 32)
            .map_err(|_| "preflight")?;
        let failed = checked.prepare_public(
            resources(&mut storage),
            GENERATION,
            Some(&mut source),
            |_, _| {
                calls += 1;
                Some(31)
            },
        );
        assert_eq!(failed.err(), Some(Error::Source(expected)));
    }
    assert_eq!(calls, 1);
    assert_eq!(
        slot.preflight(22, route(set), KeyInput::Raw(&raw), 1088, 32)
            .err(),
        Some(recipient::Error::ClockRollback)
    );
    let mut cell = PublicRow::EMPTY;
    for bad in [-1, 3329, 65536] {
        assert_eq!(cell.store([bad; 256]), Err(Error::Encoding));
    }
    Ok(())
}

#[test]
fn wrong_der_parameter_stops_before_expansion() -> Check {
    let (raw, pin) = fixture::<1568>(2)?;
    let mut der = [0; 1590];
    let (header, body) = der.split_first_chunk_mut::<22>().ok_or("header")?;
    // Correct size for ML-KEM-1024, but the identifier selects ML-KEM-512.
    *header = decode_hex("30820632300b06096086480165030404010382062100")?;
    body.copy_from_slice(&raw);
    let set = MlKem::Kem1024;
    let mut slot = register(set, pin)?;
    assert_eq!(
        slot.preflight(30, route(set), KeyInput::Spki(&der), 1568, 32)
            .err(),
        Some(recipient::Error::Input(
            crate::poly::mlkem::preflight::Error::PublicKey
        ))
    );
    Ok(())
}
