//! Public NIST ACVP encapsulationKeyCheck inputs and independent verdicts.

use super::MlKem;
use crate::tests::decode_hex;
use core::str::Lines;

const CASES: &str = include_str!("../vectors/mlkem-check.txt");
type Check = Result<(), &'static str>;

fn group<const EK: usize>(
    rows: &mut Lines<'_>,
    set: MlKem,
    parameter: &str,
    tg: &str,
    first: usize,
    accepted: [usize; 5],
) -> Check {
    for id in first..first + 10 {
        let mut fields = rows.next().ok_or("missing ACVP case")?.split(' ');
        let mut row = [""; 5];
        for item in &mut row {
            *item = fields.next().ok_or("missing ACVP field")?;
        }
        assert!(fields.next().is_none(), "extra field in tcId {id}");
        let [param, group_id, tc, verdict, hex] = row;
        assert_eq!((param, group_id), (parameter, tg));
        assert_eq!(tc.parse::<usize>(), Ok(id));
        let expected = accepted.contains(&id);
        assert_eq!(verdict.parse::<bool>(), Ok(expected), "NIST tcId {id}");
        let ek = decode_hex::<EK>(hex)?;
        assert_eq!(
            set.decode_encapsulation_key(&ek).is_some(),
            expected,
            "decode tgId {tg}, tcId {id}"
        );
        assert_eq!(
            set.prepare_encapsulation(&ek).is_some(),
            expected,
            "prepare tgId {tg}, tcId {id}"
        );
    }
    Ok(())
}

#[test]
fn encapsulation_key_checks() -> Check {
    let mut rows = CASES.lines();
    group::<800>(
        &mut rows,
        MlKem::Kem512,
        "512",
        "8",
        116,
        [116, 118, 122, 123, 125],
    )?;
    group::<1184>(
        &mut rows,
        MlKem::Kem768,
        "768",
        "10",
        136,
        [139, 142, 143, 144, 145],
    )?;
    group::<1568>(
        &mut rows,
        MlKem::Kem1024,
        "1024",
        "12",
        156,
        [158, 160, 161, 163, 164],
    )?;
    assert!(rows.next().is_none(), "extra ACVP case");
    Ok(())
}
