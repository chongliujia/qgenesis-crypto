//! R54.1. The same two public NIST keys travel as raw bytes and as RFC 9935 SPKI.
//! SHA3-256 pins were computed by OpenSSL 3.5.9 on the raw ek column alone.

use super::{Error, KeyInput, MlKem, Record, Route, Slot, preflight};
use crate::{requests::Field, tests::decode_hex};

type Check<T = ()> = Result<T, &'static str>;
type Outcome = Result<[u8; 32], Error>;
const CASES: &str = include_str!("../vectors/mlkem-check.txt");

struct Pair {
    set: MlKem,
    group: &'static str,
    ids: [&'static str; 2],
    hashes: [&'static str; 2],
    prefix: &'static str,
    ciphertext: usize,
    bits: usize,
}

impl Pair {
    fn key<const K: usize>(&self, id: &str) -> Check<[u8; K]> {
        let parameter = match self.set {
            MlKem::Kem512 => "512",
            MlKem::Kem768 => "768",
            MlKem::Kem1024 => "1024",
        };
        let mut rows = CASES.lines().filter_map(|line| {
            let mut fields = line.split(' ');
            let labels = [
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            ];
            let ek = fields.next()?;
            (labels == [parameter, self.group, id, "true"] && fields.next().is_none()).then_some(ek)
        });
        let raw = decode_hex(rows.next().ok_or("missing accepted key")?)?;
        assert!(rows.next().is_none(), "duplicate tcId {id}");
        Ok(raw)
    }

    fn sequence(&self, [old, new]: [KeyInput<'_>; 2]) -> Check {
        let route = Route {
            id: b"recipient-01",
            purpose: b"QGX/FILE/v1",
            set: self.set,
        };
        let [first, second] = self.hashes;
        let old_hash = decode_hex(first)?;
        let new_hash = decode_hex(second)?;
        assert_ne!(old_hash, new_hash);
        let initial = Record {
            revision: 7,
            hash: old_hash,
            valid: 100..200,
            fresh_until: 120,
        };
        let mut slot = Slot::new(route, initial).map_err(|_| "initial record")?;
        let mut totals = [0; 2];
        let mut check = |slot: &mut Slot<'_>, now, input: KeyInput<'_>, expected: Outcome| {
            let mut calls = 0;
            let result = slot
                .preflight(now, route, input, self.ciphertext, 32)
                .map(|checked| {
                    let status = checked.plan().check(self.bits, |field, width| {
                        assert_eq!((field, width), (Field::KemM, 32));
                        calls += 1;
                        Some(width)
                    });
                    assert_eq!(status, Ok(()));
                    *checked.key().hash()
                });
            assert_eq!(result, expected, "tgId {}, time {now}", self.group);
            assert_eq!(calls, usize::from(expected.is_ok()));
            totals[0] += 1;
            totals[1] += calls;
        };
        let mismatch = || Err(Error::Input(preflight::Error::Recipient));
        check(&mut slot, 119, old, Ok(old_hash));
        check(&mut slot, 119, new, mismatch());
        check(&mut slot, 120, old, Err(Error::Stale));
        let next = Record {
            revision: 8,
            hash: new_hash,
            valid: 121..240,
            fresh_until: 180,
        };
        assert_eq!(slot.update(121, route, 7, next), Ok(()));
        check(&mut slot, 121, old, mismatch());
        check(&mut slot, 121, new, Ok(new_hash));
        assert_eq!(slot.revoke(route, 8), Ok(()));
        check(&mut slot, 122, new, Err(Error::Revoked));
        assert_eq!(totals, [6, 2]);
        Ok(())
    }

    fn both_formats<const K: usize, const DER: usize>(&self) -> Check {
        let [first, second] = self.ids;
        let old = self.key::<K>(first)?;
        let new = self.key::<K>(second)?;
        self.sequence([KeyInput::Raw(&old), KeyInput::Raw(&new)])?;

        // Use the independent OpenSSL prefixes from mlkem-exchange.md.
        let mut wire = [[0; DER]; 2];
        for (out, key) in wire.iter_mut().zip([&old, &new]) {
            let (prefix, body) = out.split_first_chunk_mut::<22>().ok_or("short SPKI")?;
            *prefix = decode_hex(self.prefix)?;
            assert_eq!(body.len(), K);
            body.copy_from_slice(key);
        }
        self.sequence(wire.each_ref().map(|der| KeyInput::Spki(der)))
    }
}

#[test]
fn rotation_across_public_encodings() -> Check {
    Pair {
        set: MlKem::Kem512,
        group: "8",
        ids: ["116", "118"],
        hashes: [
            "d33e1f5042eba9c50ac3a28a18e54eeb8bd34dacf5e2c67b2078c21be16feb6d",
            "9bc3664c3d6af9e484b14cbe0fd68b37176418719527c1ab91ad1a49a630fb61",
        ],
        prefix: "30820332300b06096086480165030404010382032100",
        ciphertext: 768,
        bits: 128,
    }
    .both_formats::<800, 822>()?;
    Pair {
        set: MlKem::Kem768,
        group: "10",
        ids: ["139", "142"],
        hashes: [
            "84258a6d10d34c966e834aea7b10d2e89714365d98be2755d5f674fce781559c",
            "5ed9704309165d4687d1e66e4562ef96727b94c376f5794f43dad314111bd4ae",
        ],
        prefix: "308204b2300b0609608648016503040402038204a100",
        ciphertext: 1088,
        bits: 192,
    }
    .both_formats::<1184, 1206>()?;
    Pair {
        set: MlKem::Kem1024,
        group: "12",
        ids: ["158", "160"],
        hashes: [
            "60e0b004a747511389b720c164c205b7d4081ef17d5f1f9c3e7b594ea5f763a8",
            "c4bdb21ffd033fe4d6cf32c671efacff9bd0f91c4426589d5ae2959391398256",
        ],
        prefix: "30820632300b06096086480165030404030382062100",
        ciphertext: 1568,
        bits: 256,
    }
    .both_formats::<1568, 1590>()
}
