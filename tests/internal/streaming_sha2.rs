//! S79.2. Simulate only the byte count at each SHA-2 input limit.

use super::super::{MessageHash, SlhDsa, VerifyError};
use crate::slh::Shape::{S128, S192};

#[test]
fn length_errors_are_terminal() -> Result<(), &'static str> {
    for (shape, key, sig) in [
        (S128, &[0; 32][..], &[0; 7_856][..]),
        (S192, &[0; 48], &[0; 16_224]),
    ] {
        let mut verification = SlhDsa::Sha2(shape)
            .start_verify(key, &[0; 255], sig)
            .map_err(|_| "prefix failed")?
            .ok_or("layout rejected")?;
        // MAX - 15 is one byte below the largest byte-aligned bit length.
        match &mut verification.hash {
            MessageHash::Sha256(hash) => {
                assert_eq!(hash.bits, Some((3 * 16 + 2 + 255) * 8));
                hash.bits = Some(u64::MAX - 15);
            }
            MessageHash::Sha512(hash) => {
                assert_eq!(hash.bits, Some((3 * 24 + 2 + 255) * 8));
                hash.bits = Some(u128::MAX - 15);
            }
            MessageHash::Shake(_) => return Err("unexpected hash family"),
        }
        assert_eq!(verification.update(&[1]), Ok(()));
        assert_eq!(verification.update(&[]), Ok(()));
        assert_eq!(verification.update(&[2]), Err(VerifyError::Length));
        assert_eq!(verification.update(&[]), Err(VerifyError::Length));
        assert_eq!(verification.update(&[3]), Err(VerifyError::Length));
        assert_eq!(verification.finish(), Err(VerifyError::Length));
    }
    Ok(())
}
