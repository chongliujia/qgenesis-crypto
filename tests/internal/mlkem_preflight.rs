//! Public inputs only. Sizes are independent constants from FIPS 203 Table 3.

use super::{
    Error,
    KeyInput::{Raw, Spki},
    MlKem::{self, Kem512, Kem768, Kem1024},
};
use crate::{
    poly::mlkem::Sizes,
    requests::{
        Error as RequestError,
        Field::{self, KemD, KemM, KemZ},
        Plan,
    },
    tests::decode_hex,
};

const CASES: [(MlKem, usize, usize, usize); 3] = [
    (Kem512, 800, 1632, 768),
    (Kem768, 1184, 2400, 1088),
    (Kem1024, 1568, 3168, 1568),
];
type Check = Result<(), &'static str>;

fn wrong(n: usize) -> [usize; 4] {
    [0, n - 1, n + 1, usize::MAX]
}

fn count(plan: &Plan, bits: usize, expected: &[Field]) {
    let mut calls = 0;
    assert_eq!(
        plan.check(bits, |field, width| {
            assert_eq!(expected.get(calls), Some(&field));
            assert_eq!(width, 32);
            calls += 1;
            Some(width)
        }),
        Ok(())
    );
    assert_eq!(calls, expected.len());
}

#[test]
fn generation_sizes_and_requests() -> Check {
    for ((set, ek, expanded_dk, ciphertext), bits) in CASES.into_iter().zip([128, 192, 256]) {
        assert_eq!(
            set.sizes(),
            Sizes {
                ek,
                expanded_dk,
                ciphertext
            }
        );
        for (a, b) in wrong(ek).into_iter().zip(wrong(expanded_dk)) {
            assert_eq!(
                set.preflight_generation(a, expanded_dk).err(),
                Some(Error::OutputLength)
            );
            assert_eq!(
                set.preflight_generation(ek, b).err(),
                Some(Error::OutputLength)
            );
        }
        let plan = set
            .preflight_generation(ek, expanded_dk)
            .map_err(|_| "generation")?;
        count(&plan, bits, &[KemD, KemZ]);
    }
    Ok(())
}

#[test]
fn output_lengths_precede_input_checks() {
    for (set, _, _, ciphertext) in CASES {
        for (bad_ct, bad_shared) in wrong(ciphertext).into_iter().zip(wrong(32)) {
            for (c, shared) in [(bad_ct, 32), (ciphertext, bad_shared)] {
                assert_eq!(
                    set.preflight_encapsulation(Spki(&[]), &[0; 32], c, shared)
                        .err(),
                    Some(Error::OutputLength)
                );
            }
            assert_eq!(
                set.preflight_decapsulation(&[], bad_shared).err(),
                Some(Error::OutputLength)
            );
        }
        assert_eq!(
            set.preflight_encapsulation(Raw(&[]), &[0; 32], ciphertext, 32)
                .err(),
            Some(Error::PublicKey)
        );
    }
}

#[test]
fn equal_lengths_have_distinct_roles() -> Check {
    let mut input = [0; 1568];
    // First coefficient is 3329, but these bits can still encode a ciphertext.
    input[..2].copy_from_slice(&[1, 13]);
    assert_eq!(
        Kem1024
            .preflight_encapsulation(Raw(&input), &[0; 32], 1568, 32)
            .err(),
        Some(Error::PublicKey)
    );
    let (view, plan) = Kem1024
        .preflight_decapsulation(&input, 32)
        .map_err(|_| "length")?;
    assert!(view.u(3).is_some());
    assert!(view.u(4).is_none());
    count(&plan, 0, &[]);
    Ok(())
}

fn sample<const K: usize, const C: usize>(
    row: Option<&str>,
    set: MlKem,
    name: &str,
    bits: usize,
) -> Check {
    let mut fields = row.ok_or("missing public case")?.split(' ');
    assert_eq!(fields.next(), Some(name));
    let mut ek = decode_hex::<K>(fields.next().ok_or("key")?)?;
    let pin = decode_hex::<32>(fields.next().ok_or("digest")?)?;
    let ct = decode_hex::<C>(fields.next().ok_or("ciphertext")?)?;

    let (key, plan) = set
        .preflight_encapsulation(Raw(&ek), &pin, C, 32)
        .map_err(|_| "raw")?;
    assert_eq!(key.hash(), &pin);
    count(&plan, bits, &[KemM]);
    let mut calls = 0;
    assert_eq!(
        plan.check(bits - 1, |_, _| {
            calls += 1;
            None
        }),
        Err(RequestError::Strength)
    );
    assert_eq!(calls, 0);
    assert_eq!(
        plan.check(bits, |_, _| {
            calls += 1;
            None
        }),
        Err(RequestError::Source)
    );
    assert_eq!(calls, 1);

    let mut der = [0; 1590];
    let spki = der.get_mut(..K + 22).ok_or("SPKI length")?;
    key.encode_spki(spki).ok_or("export")?;
    let (imported, requests) = set
        .preflight_encapsulation(Spki(spki), &pin, C, 32)
        .map_err(|_| "SPKI")?;
    assert_eq!(imported.hash(), &pin);
    count(&requests, bits, &[KemM]);
    for input in [Raw(spki), Spki(&ek)] {
        assert_eq!(
            set.preflight_encapsulation(input, &pin, C, 32).err(),
            Some(Error::PublicKey)
        );
    }
    for i in 0..32 {
        let mut wrong_pin = pin;
        *wrong_pin.get_mut(i).ok_or("pin offset")? ^= 1;
        assert_eq!(
            set.preflight_encapsulation(Spki(spki), &wrong_pin, C, 32)
                .err(),
            Some(Error::Recipient)
        );
    }
    // Change only the unrestricted seed. Encoding remains valid but the
    // independent trusted digest must still prevent this key substitution.
    *ek.last_mut().ok_or("empty key")? ^= 1;
    assert!(set.decode_encapsulation_key(&ek).is_some());
    assert_eq!(
        set.preflight_encapsulation(Raw(&ek), &pin, C, 32).err(),
        Some(Error::Recipient)
    );

    let (_, receive) = set
        .preflight_decapsulation(&ct, 32)
        .map_err(|_| "ciphertext length")?;
    count(&receive, 0, &[]);
    let bytes = [0; 1569];
    for size in [0, C - 1, C + 1] {
        let bad = bytes.get(..size).ok_or("invalid test length")?;
        assert_eq!(
            set.preflight_decapsulation(bad, 32).err(),
            Some(Error::CiphertextLength)
        );
    }
    Ok(())
}

#[test]
fn recipient_pin_and_request_order() -> Check {
    let mut rows = include_str!("../vectors/mlkem-exchange.txt").lines();
    sample::<800, 768>(rows.next(), Kem512, "512", 128)?;
    sample::<1184, 1088>(rows.next(), Kem768, "768", 192)?;
    sample::<1568, 1568>(rows.next(), Kem1024, "1024", 256)?;
    assert_eq!(rows.next(), None);
    Ok(())
}
