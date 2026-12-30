mod bitops;
mod differential;
mod math;
mod request_lifecycle;
mod secret_contract;
mod sponge;
pub(crate) mod transfer_signatures;
mod verified_transfer;

pub(crate) fn decode_hex<const N: usize>(field: &str) -> Result<[u8; N], &'static str> {
    let (pairs, tail) = field.as_bytes().as_chunks::<2>();
    if pairs.len() != N || !tail.is_empty() || !field.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex field");
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(pairs) {
        let digits = core::str::from_utf8(pair).map_err(|_| "invalid hex digits")?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| "invalid byte")?;
    }
    Ok(bytes)
}
