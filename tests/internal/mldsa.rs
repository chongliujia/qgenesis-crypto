//! D01–D05. Public FIPS 204 inputs and synthetic encoding checks.
//! A well-formed signature with an in-range response still needs verification.
use super::{MlDsa, SignatureParts};
use crate::tests::decode_hex;

type Check<T> = Result<T, &'static str>;
const VECTORS: &str = include_str!("../vectors/mldsa-format.txt");

fn vector(prefix: &str) -> Check<[&'static str; 9]> {
    let row = VECTORS
        .lines()
        .find_map(|s| s.strip_prefix(prefix))
        .ok_or("missing case")?;
    let mut fields = row.split(' ');
    let mut record = [""; 9];
    for field in &mut record {
        *field = fields.next().ok_or("short record")?;
    }
    assert!(fields.next().is_none());
    Ok(record)
}

// Independent inverse of unpacking. Write all 256 integers one bit at a time,
// least significant bit first. Refuse any bits outside the encoded width.
fn pack(codes: &[i64; 256], width: usize, bytes: &mut [u8]) -> Check<()> {
    assert_eq!(bytes.len(), 32 * width);
    bytes.fill(0);
    for (i, &code) in codes.iter().enumerate() {
        assert!(code >= 0);
        let mut x = code;
        for j in 0..width {
            let bit = i * width + j;
            if x % 2 == 1 {
                *bytes.get_mut(bit / 8).ok_or("invalid packed position")? |= 1 << (bit % 8);
            }
            x /= 2;
        }
        assert_eq!(x, 0);
    }
    Ok(())
}

fn check_hints(sig: &SignatureParts<'_>, hints: &[u8], omega: usize, k: usize) -> Check<()> {
    let mut start = 0;
    for i in 0..k {
        let end = usize::from(*hints.get(omega + i).ok_or("missing count")?);
        let section = hints.get(start..end).ok_or("invalid hint bounds")?;
        assert_eq!(sig.hint(i), Some(section));
        start = end;
    }
    Ok(())
}

fn check_layout<const P: usize, const S: usize>(
    set: MlDsa,
    prefix: &str,
    (k, l): (usize, usize),
    c: usize,
    width: usize,
    omega: usize,
) -> Check<()> {
    let [_, key, signature, first, second, norm, index, t, _] = vector(prefix)?;
    let pk_bytes = decode_hex::<P>(key)?;
    let sig_bytes = decode_hex::<S>(signature)?;
    let pk = set
        .decode_public_key(&pk_bytes)
        .ok_or("rejected public key")?;
    let sig = set
        .decode_signature(&sig_bytes)
        .ok_or("rejected signature")?;
    assert_eq!(Some(pk.rho()), pk_bytes.first_chunk::<32>());
    assert_eq!(Some(sig.challenge()), sig_bytes.get(..c));
    assert_eq!(P, 32 + k * 320);
    assert_eq!(S, c + l * 32 * width + omega + k);
    let mut reconstructed = [0; 320];
    let hints = sig_bytes
        .get(S - omega - k..)
        .ok_or("missing hint encoding")?;
    check_hints(&sig, hints, omega, k)?;
    for i in 0..k {
        let row = pk.t1(i).ok_or("missing t1 row")?;
        if i == 0 {
            assert_eq!(t.parse(), Ok(row[0]));
        }
        pack(&row, 10, &mut reconstructed)?;
        let offset = 32 + 320 * i;
        assert_eq!(
            pk_bytes.get(offset..offset + 320),
            Some(reconstructed.as_slice())
        );
    }
    let response = sig_bytes
        .get(c..c + l * 32 * width)
        .ok_or("missing response")?;
    check_response(&sig, response, l, width, [first, second, norm, index])
}

fn check_response(
    sig: &SignatureParts<'_>,
    response: &[u8],
    l: usize,
    width: usize,
    [first, second, norm, index]: [&str; 4],
) -> Check<()> {
    let mut reconstructed = [0; 640];
    let mut maximum = (0_u64, 0);
    let gamma = 1_i64 << (width - 1);
    for i in 0..l {
        let z = sig.z(i).ok_or("missing z row")?;
        if i == 0 {
            assert_eq!(first.parse(), Ok(z[0]));
            assert_eq!(second.parse(), Ok(z[1]));
        }
        for (j, coefficient) in z.iter().enumerate() {
            if coefficient.unsigned_abs() > maximum.0 {
                maximum = (coefficient.unsigned_abs(), 256 * i + j);
            }
        }
        let packed = reconstructed.get_mut(..32 * width).ok_or("bad z width")?;
        pack(&z.map(|x| gamma - x), width, packed)?;
        let offset = 32 * width * i;
        assert_eq!(response.get(offset..offset + packed.len()), Some(&*packed));
    }
    assert_eq!(norm.parse(), Ok(maximum.0));
    assert_eq!(index.parse(), Ok(maximum.1));
    assert!(sig.accepts_z_norm());
    Ok(())
}

#[test]
fn published_layout_and_coefficients() -> Check<()> {
    assert_eq!(VECTORS.lines().count(), 3);
    check_layout::<1312, 2420>(MlDsa::Dsa44, "44 1 3 ", (4, 4), 32, 18, 80)?;
    check_layout::<1952, 3309>(MlDsa::Dsa65, "65 3 44 ", (6, 5), 48, 20, 55)?;
    check_layout::<2592, 4627>(MlDsa::Dsa87, "87 5 63 ", (8, 7), 64, 20, 75)
}

#[test]
fn invalid_lengths_and_indices() -> Check<()> {
    let zeros = [0; 4628];
    for (set, p, s, k, l) in [
        (MlDsa::Dsa44, 1312, 2420, 4, 4),
        (MlDsa::Dsa65, 1952, 3309, 6, 5),
        (MlDsa::Dsa87, 2592, 4627, 8, 7),
    ] {
        for n in [0, p - 1, p + 1] {
            assert!(
                set.decode_public_key(zeros.get(..n).ok_or("key size")?)
                    .is_none()
            );
        }
        for n in [0, s - 1, s + 1] {
            assert!(
                set.decode_signature(zeros.get(..n).ok_or("signature size")?)
                    .is_none()
            );
        }
        let pk = set
            .decode_public_key(zeros.get(..p).ok_or("key size")?)
            .ok_or("key")?;
        let sig = set
            .decode_signature(zeros.get(..s).ok_or("signature size")?)
            .ok_or("signature")?;
        assert!(!sig.accepts_z_norm());
        for i in [k, usize::MAX] {
            assert!(pk.t1(i).is_none());
            assert!(sig.hint(i).is_none());
        }
        for i in [l, usize::MAX] {
            assert!(sig.z(i).is_none());
        }
    }
    Ok(())
}

#[test]
fn hint_canonical_encoding() -> Check<()> {
    let set = MlDsa::Dsa65;
    let [_, _, encoded, ..] = vector("65 3 44 ")?;
    let original = decode_hex::<3309>(encoded)?;
    let h = original.last_chunk::<61>().ok_or("missing hints")?;
    assert_eq!(&h[..2], &[5, 11]);
    assert_eq!(&h[55..], &[9, 12, 20, 27, 32, 38]);
    assert_eq!(h[38], 0);
    // Duplicate, decreasing index, decreasing end, unused byte, excessive end.
    for (offset, value) in [(1, 5), (1, 4), (56, 8), (38, 1), (60, 56)] {
        let mut edited = original;
        *edited
            .last_chunk_mut::<61>()
            .and_then(|hint| hint.get_mut(offset))
            .ok_or("bad hint offset")? = value;
        assert!(
            set.decode_signature(&edited).is_none(),
            "offset={offset}, value={value}"
        );
    }

    // Ordering restarts at each row. Empty rows repeat the preceding end.
    let mut raw = [0; 3309];
    let hint = raw.last_chunk_mut::<61>().ok_or("missing hints")?;
    hint[..4].copy_from_slice(&[0, 255, 0, 1]);
    hint[55..].copy_from_slice(&[2, 2, 4, 4, 4, 4]);
    let sig = set.decode_signature(&raw).ok_or("rejected legal rows")?;
    assert_eq!(sig.hint(0), Some([0, 255].as_slice()));
    assert_eq!(sig.hint(1), Some([].as_slice()));
    assert_eq!(sig.hint(2), Some([0, 1].as_slice()));

    let hint = raw.last_chunk_mut::<61>().ok_or("missing hints")?;
    for (dest, byte) in hint[..55].iter_mut().zip(0_u8..) {
        *dest = byte;
    }
    hint[55..].fill(55);
    let full = set
        .decode_signature(&raw)
        .ok_or("rejected full hint list")?;
    assert_eq!(full.hint(0).map(<[u8]>::len), Some(55));
    Ok(())
}

#[test]
fn signed_norm_boundaries() -> Check<()> {
    for (set, s, c, width, l, bound) in [
        (MlDsa::Dsa44, 2420, 32, 18, 4, 130_994),
        (MlDsa::Dsa65, 3309, 48, 20, 5, 524_092),
        (MlDsa::Dsa87, 4627, 64, 20, 7, 524_168),
    ] {
        let gamma = 1_i64 << (width - 1);
        let row_len = 32 * width;
        let mut buffer = [0; 4627];
        let bytes = buffer.get_mut(..s).ok_or("incorrect size")?;
        // z = 0 encodes as gamma. Set only the final coefficient to the test value.
        for row in bytes
            .get_mut(c..c + l * row_len)
            .ok_or("missing response")?
            .chunks_exact_mut(row_len)
        {
            pack(&[gamma; 256], width, row)?;
        }
        for x in [
            1 - gamma,
            -bound - 1,
            -bound,
            1 - bound,
            0,
            bound - 1,
            bound,
            bound + 1,
            gamma,
        ] {
            let mut codes = [gamma; 256];
            codes[255] = gamma - x;
            let last = bytes
                .get_mut(c + (l - 1) * row_len..c + l * row_len)
                .ok_or("last z row")?;
            pack(&codes, width, last)?;
            let sig = set
                .decode_signature(bytes)
                .ok_or("decoding applied norm bound")?;
            assert_eq!(sig.z(l - 1).ok_or("last z row")?[255], x);
            assert_eq!(sig.accepts_z_norm(), -bound < x && x < bound);
        }
    }
    Ok(())
}

// OpenSSL 3.5.9, dgst -shake256 -xoflen 64 -binary. The concatenation
// order and digests of all 12 known answers are in tests/vectors/README.md.
#[test]
fn pure_message_binding() -> Check<()> {
    let [ctx, pk, _, _, _, _, _, _, msg] = vector("65 3 44 ")?;
    let key = decode_hex::<1952>(pk)?;
    let public = MlDsa::Dsa65
        .decode_public_key(&key)
        .ok_or("tc44 public key")?;
    let context = decode_hex::<5>(ctx)?;
    assert_eq!(context, [0xc8, 0x43, 0x94, 0x27, 0xf7]);
    let message = decode_hex::<565>(msg)?;
    assert_eq!(message[0], 0x14);
    let mut alternate = message;
    alternate[0] = 0x15;
    let changed_ctx = [0xc8, 0x43, 0x94, 0x27, 0xf6];
    assert_eq!(
        public.tr(),
        decode_hex(
            "2f93b061e94ccb7b7e04e991c24ded2c2080363a698072bc1af3c1b598a62fd9\
                4f7d8abafe225eb28d5cd92f20b8f093d4b55c660af1f1a9238bb7a8ab82000e"
        )?
    );
    let cases: [(&[u8], &[u8], &str); 7] = [
        (
            &context,
            &message,
            "ac2816ae7ba33da25c2b5ba1efb4e3b6cea2e4fc46b85187bdd60f4439ea1bd2\
                ea978828790da6941a1a7abb59e3952b81f3c1fe74395334922f257599a1fcbf",
        ),
        (
            &changed_ctx,
            &message,
            "9abce66011a6ef82aabff3fc2720701b3dc53de30d7e319bdb6972d838b2afd0\
                f4a1f2849241782c59b7517e935eb21a4cacbfc31180c60e9930955906bbc64b",
        ),
        (
            &context,
            &alternate,
            "5f09d73e69a2f3dab8d1c9fc7a2357f2cff110ade8c7cf6cf3a55a6bf8b2ddd4\
                ed3a17544ff2366e044e0c85c7017dd57a5d373386440572009dd5a7864494bf",
        ),
        (
            &[],
            &message,
            "17f8cf2a2bb2baad3de0b2f02c5f1b334851f4626c89641a4927ae3c13568a42\
                7bda67a2f5436049948b95e87b872ab2db1df7e474e4c60556deae8109a0452e",
        ),
        (
            &[0; 255],
            &message,
            "fb9489af655c52ecb23929833785e5918e2da0b607209fae35ae7ab3ce4ed263\
                c8b728d60718d5da25f29c0bd8c0d2a8ca47ba61c496b2f3dffc3454ec5094b0",
        ),
        (
            &context,
            &[],
            "bc362d56a2ff1b42f057a171952b5ec5503ffc46d3e2c04974f78169fb76d9ea\
                21c13efd3cafdb0bf54ef2afd0ca9cb2f1e4ef300ccd041169e62eed32ff025e",
        ),
        (
            &[],
            &[],
            "5a15c50eb97dd6751188d2c20e4860c8e2c2476847d5db951a3dd9a5ee282be9\
                ebccc35e2873708d481cd3654cbe55d3dfe4476ab6f32831cfdc1e648efda19e",
        ),
    ];
    for (ctx, msg, expected) in cases {
        assert_eq!(public.mu(ctx, msg), Some(decode_hex(expected)?));
    }
    assert!(public.mu(&[0; 256], &message).is_none());

    check_other_parameter_sets()
}

fn check_other_parameter_sets() -> Check<()> {
    let [_, pk, _, _, _, _, _, _, "-"] = vector("44 1 3 ")? else {
        return Err("unexpected message");
    };
    let key = decode_hex::<1312>(pk)?;
    let public = MlDsa::Dsa44
        .decode_public_key(&key)
        .ok_or("tc3 public key")?;
    assert_eq!(
        public.tr(),
        decode_hex(
            "09ea70ac9857d056753b2fa962e59ceb386158712edbcc8ccd15311fc77a27ff\
                3bef02ae95fbe49099d62c0fc116ab4dfb8e0b3b0fe5efc733e0a5cf7396e86a"
        )?
    );
    assert_eq!(
        public.mu(&[], &[]),
        Some(decode_hex(
            "b4c1523fcc07096b2eac5686b9d1e5f6ebcfdc33d95a2747faae8f1f51b44ded\
                f76b91e7efc2869477e2c1e48928ed2a0f161d4bf8759157855b2f5905bd3555"
        )?)
    );

    let [_, pk, _, _, _, _, _, _, "-"] = vector("87 5 63 ")? else {
        return Err("unexpected message");
    };
    let key = decode_hex::<2592>(pk)?;
    let public = MlDsa::Dsa87
        .decode_public_key(&key)
        .ok_or("tc63 public key")?;
    assert_eq!(
        public.tr(),
        decode_hex(
            "393de54c8c9d95cc1ae079292369492adff6692eb6ab6cb4067a0bb0ad270342\
                11da5f86292e24a10c10923e351c1c3885e868627cac09b5793627e3345dbdcb"
        )?
    );
    assert_eq!(
        public.mu(&[], &[]),
        Some(decode_hex(
            "1c0028947775a2d5abf6e31f713804cf8fab5e294b7a3f0e9555727023988996\
                bdc4bbe2baceda85c688ce7f02e6a9adb680249fb92f3b06ea1df918c9f4018d"
        )?)
    );
    Ok(())
}
