pub fn mod_add(a: u64, b: u64, q: u64) -> u64 {
    assert!(q > 0);
    ((a as u128 + b as u128) % q as u128) as u64
}

pub fn mod_sub(a: u64, b: u64, q: u64) -> u64 {
    assert!(q > 0);

    let a = a as u128 % q as u128;
    let b = b as u128 % q as u128;
    let q = q as u128;

    ((a + q - b) % q) as u64
}

pub fn mod_mul(a: u64, b: u64, q: u64) -> u64 {
    assert!(q > 0);
    ((a as u128 * b as u128) % q as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mod_add() {
        assert_eq!(mod_add(17, 9, 5), 1);
    }

    #[test]
    fn test_mod_sub() {
        assert_eq!(mod_sub(3, 7, 5), 1);
    }

    #[test]
    fn test_mod_mul() {
        assert_eq!(mod_mul(7, 8, 5), 1);
    }
}
