//! Chapter 077. Incremental fixed digests of public messages.

use crate::{
    hash::Absorber,
    sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512},
    tests::decode_hex,
};

type Check<T> = Result<T, &'static str>;

fn message<'a>(hex: &str, n: usize, storage: &'a mut [u8]) -> Check<&'a [u8]> {
    let bytes = storage.get_mut(..n).ok_or("oversized vector")?;
    if n == 0 {
        assert_eq!(hex, "-");
    } else {
        let (pairs, tail) = hex.as_bytes().as_chunks::<2>();
        assert_eq!(pairs.len(), n);
        assert!(tail.is_empty());
        for (byte, pair) in bytes.iter_mut().zip(pairs) {
            let [value] = decode_hex(core::str::from_utf8(pair).map_err(|_| "invalid hex")?)?;
            *byte = value;
        }
    }
    Ok(bytes)
}

fn every_cut<S, const N: usize>(
    rows: &mut core::str::Lines<'_>,
    name: &str,
    r: usize,
    new: fn() -> S,
    update: fn(&mut S, &[u8]),
    finalize: fn(S) -> [u8; N],
) -> Check<()> {
    let mut storage = [0; 2 * 144 + 1];
    for n in [0, 1, r - 2, r - 1, r, r + 1, 2 * r - 1, 2 * r, 2 * r + 1] {
        let mut fields = rows.next().ok_or("missing row")?.split(' ');
        assert_eq!(fields.next(), Some(name));
        let _source = fields.next().ok_or("missing source")?;
        let input = message(fields.next().ok_or("missing input")?, n, &mut storage)?;
        let expected = decode_hex(fields.next().ok_or("missing answer")?)?;
        assert!(fields.next().is_none());
        for cut in 0..=n {
            let (first, second) = input.split_at(cut);
            let mut state = new();
            for part in [&[][..], first, &[], second, &[]] {
                update(&mut state, part);
            }
            assert_eq!(finalize(state), expected, "{name}, n={n}, cut={cut}");
        }
    }
    Ok(())
}

#[test]
fn fixed_answers_at_every_cut() -> Check<()> {
    let mut rows = include_str!("../vectors/sha3-shake.txt").lines();
    every_cut(
        &mut rows,
        "SHA3_224",
        144,
        Sha3_224::new,
        Sha3_224::update,
        Sha3_224::finalize,
    )?;
    every_cut(
        &mut rows,
        "SHA3_256",
        136,
        Sha3_256::new,
        Sha3_256::update,
        Sha3_256::finalize,
    )?;
    every_cut(
        &mut rows,
        "SHA3_384",
        104,
        Sha3_384::new,
        Sha3_384::update,
        Sha3_384::finalize,
    )?;
    every_cut(
        &mut rows,
        "SHA3_512",
        72,
        Sha3_512::new,
        Sha3_512::update,
        Sha3_512::finalize,
    )?;
    Ok(())
}

#[test]
fn incremental_interop_answers() -> Check<()> {
    let mut storage = [0; 273 + 137 * 99];
    let mut count = 0;
    for row in include_str!("../vectors/sha3-256-interop.txt").lines() {
        count += 1;
        let mut fields = row.split(' ');
        let n = fields
            .next()
            .ok_or("missing length")?
            .parse()
            .map_err(|_| "bad length")?;
        let input = message(fields.next().ok_or("missing input")?, n, &mut storage)?;
        let expected = decode_hex(fields.next().ok_or("missing answer")?)?;
        assert!(fields.next().is_none());
        for size in [1, 137] {
            let mut state = Sha3_256::new();
            for part in input.chunks(size) {
                state.update(part);
            }
            assert_eq!(state.finalize(), expected, "row {count}, chunk={size}");
        }
        // The chapter's worked example crosses a full rate with a single byte.
        if count == 239 {
            assert_eq!(input.len(), 137);
            let (first, last) = input.split_at(135);
            let (middle, end) = last.split_at(1);
            let mut state = Sha3_256::new();
            state.update(first);
            state.update(middle);
            state.update(end);
            assert_eq!(state.finalize(), expected);
        }
    }
    assert_eq!(count, 241);
    Ok(())
}

#[test]
fn large_public_stream() -> Check<()> {
    // OpenSSL 3.5.9 answers and input checksum in H77.3.
    let mut block = [0; 256];
    for (byte, value) in block.iter_mut().zip(0u8..=255) {
        *byte = value;
    }
    let mut a = Sha3_224::new();
    let mut b = Sha3_256::new();
    let mut c = Sha3_384::new();
    let mut d = Sha3_512::new();
    for part in core::iter::repeat_n(block.as_slice(), 4096).chain([&[0][..]]) {
        a.update(part);
        b.update(part);
        c.update(part);
        d.update(part);
    }
    assert_eq!(
        a.finalize(),
        decode_hex("cbc022ed30719b746452e1517b44f1e8374a6f9081c6adf9c0ac3353")?
    );
    assert_eq!(
        b.finalize(),
        decode_hex("bda1ee9d57d2d9dd10d152a3373c82aaeaec57f854e33a3b1df89cc3e7718d1a")?
    );
    assert_eq!(
        c.finalize(),
        decode_hex(concat!(
            "fc93a146380e1b5d608876e6bdbb5e2f750d2d42abe82669",
            "8419921cbbfe23c51e9fb1f57a6f07069cda4c98b67d377b"
        ))?
    );
    assert_eq!(
        d.finalize(),
        decode_hex(concat!(
            "2eeda88943ef382ddc0de94b604eafe653e9e473b53dfd5dc23a1ca724983b08",
            "1731d72a2a8ab5cb7b1b552c6ff0e9e94f388b720673d1be8687262683362406"
        ))?
    );
    Ok(())
}

#[test]
fn independent_state_bounds() -> Check<()> {
    for size in [
        size_of::<Sha3_224>(),
        size_of::<Sha3_256>(),
        size_of::<Sha3_384>(),
        size_of::<Sha3_512>(),
    ] {
        assert_eq!(size, size_of::<Absorber>());
        assert!(size <= 216);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size, 216);
    }

    // Rows 1 and 238 of sha3-256-interop.txt. The caller can overwrite a
    // borrowed buffer after each update, even with a second digest in flight.
    let mut empty = Sha3_256::new();
    let mut abc = Sha3_256::new();
    let mut buffer = *b"a";
    abc.update(&buffer);
    empty.update(&[]);
    buffer.fill(b'b');
    abc.update(&buffer);
    assert_eq!(
        empty.finalize(),
        decode_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")?
    );
    buffer.fill(b'c');
    abc.update(&buffer);
    assert_eq!(
        abc.finalize(),
        decode_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")?
    );
    Ok(())
}

#[test]
fn five_frame_file() -> Check<()> {
    use crate::tests::{
        history_vectors::{Corpus, ORDER},
        signed_stream::write_frame,
    };

    let corpus = Corpus::load()?;
    let mut frame = [0; 4 + 114 + 3309];
    let mut file = Sha3_256::new();
    let mut with_lf = Sha3_256::new();
    for index in ORDER {
        let (body, signature) = corpus.item(index)?;
        let mut room = frame.as_mut_slice();
        write_frame(&mut room, body, signature).map_err(|_| "could not encode frame")?;
        assert!(room.is_empty());
        let (first, rest) = frame.split_at(135);
        let (next, tail) = rest.split_at(1);
        file.update(first);
        file.update(next);
        for part in tail.chunks(512) {
            file.update(part);
        }
        with_lf.update(&frame);
    }
    with_lf.update(b"\n");
    // 125 * 136 + 135 data bytes, then a second file with exactly 126 blocks.
    assert_eq!(
        file.finalize(),
        decode_hex("f53a222b690d8fa905ebaed37d401462fdecabb73b4d526018615d44a189125e")?
    );
    assert_eq!(
        with_lf.finalize(),
        decode_hex("4bf22bae93412e250527dcfc93533125def8add41064dfeff9f7999c359764b4")?
    );
    Ok(())
}
