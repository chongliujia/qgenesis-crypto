//! R51.1–2: trusted public pins are computed outside the tested implementation.

use super::{Error, KeyInput, MlKem};
use crate::{requests::Field, tests::decode_hex};
use core::str::Lines;

type Check = Result<(), &'static str>;

struct Record {
    set: MlKem,
    group: &'static str,
    id: &'static str,
    prefix: &'static str,
    digest: &'static str,
    ciphertext: usize,
    strength: usize,
}

fn deliveries<const K: usize>(record: &Record, rows: &mut Lines<'_>) -> Check {
    let pin = decode_hex::<32>(record.digest)?;
    let mut wire = [0; 1590];
    let der = wire.get_mut(..22 + K).ok_or("oversize")?;
    let mut totals = [[0; 3]; 2];
    for _ in 0..10 {
        let mut parts = rows.next().ok_or("missing key")?.split(' ');
        let parameter = match record.set {
            MlKem::Kem512 => "512",
            MlKem::Kem768 => "768",
            MlKem::Kem1024 => "1024",
        };
        assert_eq!(parts.next(), Some(parameter));
        assert_eq!(parts.next(), Some(record.group));
        let id = parts.next().ok_or("id")?;
        let valid = parts
            .next()
            .ok_or("testPassed")?
            .parse::<bool>()
            .map_err(|_| "verdict")?;
        let key = decode_hex::<K>(parts.next().ok_or("ek")?)?;
        assert!(parts.next().is_none());
        // Wrap even invalid keys. Never use encode_spki to prepare its own inputs.
        let (head, body) = der.split_first_chunk_mut::<22>().ok_or("prefix")?;
        *head = decode_hex(record.prefix)?;
        body.copy_from_slice(&key);
        let expected = if !valid {
            Some(Error::PublicKey)
        } else if id != record.id {
            Some(Error::Recipient)
        } else {
            None
        };
        let inputs = [KeyInput::Raw(&key), KeyInput::Spki(der)];
        for (input, counts) in inputs.into_iter().zip(&mut totals) {
            let mut calls = 0;
            let outcome = record
                .set
                .preflight_encapsulation(input, &pin, record.ciphertext, 32)
                .map(|(prepared, plan)| {
                    assert_eq!(prepared.hash(), &pin);
                    let result = plan.check(record.strength, |field, width| {
                        assert_eq!((field, width), (Field::KemM, 32));
                        calls += 1;
                        Some(width)
                    });
                    assert_eq!(result, Ok(()));
                });
            assert_eq!(calls, usize::from(expected.is_none()), "tcId {id}");
            assert_eq!(outcome.as_ref().err(), expected.as_ref(), "tcId {id}");
            match outcome {
                Err(Error::PublicKey) => counts[0] += 1,
                Err(Error::Recipient) => counts[1] += 1,
                Ok(()) => counts[2] += 1,
                Err(_) => return Err("unexpected preflight error"),
            }
        }
    }
    assert_eq!(totals, [[5, 4, 1]; 2]);
    Ok(())
}

#[test]
fn pinned_public_recipients() -> Check {
    let mut rows = include_str!("../vectors/mlkem-check.txt").lines();
    deliveries::<800>(
        &Record {
            set: MlKem::Kem512,
            group: "8",
            id: "116",
            prefix: "30820332300b06096086480165030404010382032100",
            digest: "d33e1f5042eba9c50ac3a28a18e54eeb8bd34dacf5e2c67b2078c21be16feb6d",
            ciphertext: 768,
            strength: 128,
        },
        &mut rows,
    )?;
    deliveries::<1184>(
        &Record {
            set: MlKem::Kem768,
            group: "10",
            id: "139",
            prefix: "308204b2300b0609608648016503040402038204a100",
            digest: "84258a6d10d34c966e834aea7b10d2e89714365d98be2755d5f674fce781559c",
            ciphertext: 1088,
            strength: 192,
        },
        &mut rows,
    )?;
    deliveries::<1568>(
        &Record {
            set: MlKem::Kem1024,
            group: "12",
            id: "158",
            prefix: "30820632300b06096086480165030404030382062100",
            digest: "60e0b004a747511389b720c164c205b7d4081ef17d5f1f9c3e7b594ea5f763a8",
            ciphertext: 1568,
            strength: 256,
        },
        &mut rows,
    )?;
    assert!(rows.next().is_none());
    Ok(())
}
