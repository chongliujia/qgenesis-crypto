//! Public FIPS 205 checks. Checkpoints for case 337 were computed separately.

use super::{
    Domain, Node, Position, SlhDsa, VerifyError, acvp, fors_indices, hash, sha2, wots_digits,
};
use crate::slh::Shape::{F128, F192, F256, S128, S192, S256};
use crate::tests::decode_hex;

type Check = Result<(), &'static str>;

#[test]
fn sha2_fragmented_answers() -> Check {
    let mut cases = include_str!("../vectors/sha2.txt").lines();
    let mut bytes = [0; 256];
    for (byte, value) in bytes.iter_mut().zip(0..=255) {
        *byte = value;
    }
    for n in [
        0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256,
    ] {
        let mut fields = cases.next().ok_or("missing digest")?.split(' ');
        assert_eq!(fields.next().ok_or("length")?.parse::<usize>(), Ok(n));
        let short = decode_hex::<32>(fields.next().ok_or("sha256")?)?;
        let long = decode_hex::<64>(fields.next().ok_or("sha512")?)?;
        assert!(fields.next().is_none());
        let msg = if n == 3 {
            b"abc"
        } else {
            bytes.get(..n).ok_or("input")?
        };
        for i in 0..=n {
            let (left, right) = msg.split_at(i);
            let chunks = [left, &[], right];
            assert_eq!(sha2::sha256(&chunks), Some(short), "len {n} split {i}");
            assert_eq!(sha2::sha512(&chunks), Some(long), "len {n} split {i}");
        }
    }
    assert!(cases.next().is_none());
    Ok(())
}

#[test]
fn address_layouts() -> Check {
    let pos = Position {
        layer: 3,
        tree: 0x1122_3344_5566_7788,
        leaf: 0x0102,
    };
    let (a, b) = (9, 0x0abc);
    for (domain, tail) in [
        (Domain::WotsStep(9, 12), "0000000102000000090000000c"),
        (Domain::WotsPk, "01000001020000000000000000"),
        (Domain::Tree(a, b), "02000000000000000900000abc"),
        (Domain::Fors(a, b), "03000001020000000900000abc"),
        (Domain::ForsRoots, "04000001020000000000000000"),
    ] {
        let address = pos.address(domain);
        let compressed = hash::compressed(&address);
        let suffix = decode_hex::<13>(tail)?;
        assert_eq!(
            &address[..19],
            &decode_hex::<19>("00000003000000001122334455667788000000")?
        );
        assert_eq!(&address[19..], &suffix);
        assert_eq!(&compressed[..9], &decode_hex::<9>("031122334455667788")?);
        assert_eq!(&compressed[9..], &suffix);
    }
    Ok(())
}

#[test]
fn digest_boundary_bits() -> Check {
    // Independent lengths and bit counts from FIPS 205 Table 2.
    for (shape, len, md_len, tree_bits, height, count, width) in [
        (S128, 30, 21, 54, 9, 14, 12),
        (F128, 34, 25, 63, 3, 33, 6),
        (S192, 39, 30, 54, 9, 17, 14),
        (F192, 42, 33, 63, 3, 33, 8),
        (S256, 47, 39, 56, 8, 22, 14),
        (F256, 49, 40, 64, 4, 35, 9),
    ] {
        let p = SlhDsa::Shake(shape).layout();
        assert_eq!(p.digest_len(), len);
        assert!(matches!(
            p.split_digest(&[0; 50]),
            Err(VerifyError::Invariant)
        ));
        let bytes = [0xff; 49];
        let (md, pos) = p
            .split_digest(bytes.get(..len).ok_or("length")?)
            .map_err(|_| "digest")?;
        assert_eq!(md.len(), md_len);
        assert_eq!(u128::from(pos.tree), (1_u128 << tree_bits) - 1);
        assert_eq!(pos.leaf, (1 << height) - 1);
        let indices = fors_indices(md, &p).map_err(|_| "digits")?;
        assert!(indices.iter().take(count).all(|&i| i == (1 << width) - 1));
        // A low-order padding bit in md must not change a FORS index.
        if count * width % 8 != 0 {
            let mut copy = bytes;
            *copy.get_mut(md_len - 1).ok_or("last md")? ^= 1;
            assert_eq!(
                fors_indices(copy.get(..md_len).ok_or("md")?, &p),
                Ok(indices)
            );
        }
        assert!(fors_indices(&[], &p).is_err());
    }
    Ok(())
}

#[test]
fn chain_digits_and_checksum() -> Check {
    for (n, check) in [(16, [1, 14, 0]), (24, [2, 13, 0]), (32, [3, 12, 0])] {
        let digits = wots_digits([0; 32].get(..n).ok_or("zeros")?).map_err(|_| "digits")?;
        assert_eq!(digits.get(2 * n..2 * n + 3), Some(check.as_slice()));
        let max = wots_digits([255; 32].get(..n).ok_or("ones")?).map_err(|_| "digits")?;
        assert!(max.iter().take(2 * n).all(|&d| d == 15));
        assert!(max.iter().skip(2 * n).all(|&d| d == 0));
    }
    let example = decode_hex::<16>("1eee6e2c39434a9014b1200cd41d1f77")?;
    let digits = wots_digits(&example).map_err(|_| "case 337")?;
    assert_eq!(&digits[..6], &[1, 14, 14, 14, 6, 14]);
    assert_eq!(&digits[32..35], &[1, 0, 13]); // 269
    assert!(wots_digits(&[0; 33]).is_err());
    Ok(())
}

fn matches_node(node: &Node, expected: &str) -> Check {
    assert_eq!(
        node.bytes(16).map_err(|_| "node")?,
        decode_hex::<16>(expected)?
    );
    Ok(())
}

#[test]
fn chapter_337_path() -> Check {
    let v = acvp::shake128s()?;
    let set = SlhDsa::Shake(S128);
    let key = set.decode_public_key(&v.pk).ok_or("key")?;
    let sig = set.decode_signature(&v.sig).ok_or("signature")?;
    let p = set.layout();
    let mut digest = [0; 30];
    key.message_hash(sig.randomizer(), v.ctx(), v.message(), &mut digest)
        .map_err(|_| "Hmsg")?;
    assert_eq!(
        digest,
        decode_hex("9d3ef91285ee5424875be5d394f6360edcbf7a46db40c39740c527e32489")?
    );
    let (md, pos) = p.split_digest(&digest).map_err(|_| "split")?;
    let indices = fors_indices(md, &p).map_err(|_| "FORS")?;
    assert_eq!(
        &indices[..14],
        &[
            2515, 3833, 296, 1518, 1346, 1159, 1470, 1491, 2383, 1590, 237, 3263, 1956, 1755
        ]
    );
    let mut cursor = pos;
    for (i, (tree, leaf)) in [
        (215_054_394_140_643, 137),
        (420_028_113_555, 483),
        (820_367_409, 147),
        (1_602_280, 49),
        (3129, 232),
        (6, 57),
        (0, 6),
    ]
    .into_iter()
    .enumerate()
    {
        if i != 0 {
            cursor.ascend(9).map_err(|_| "layer")?;
        }
        assert_eq!(
            (usize::from(cursor.layer), cursor.tree, cursor.leaf),
            (i, tree, leaf)
        );
    }
    let group = sig.fors().get(..208).ok_or("group")?;
    let leaf = key
        .node(
            pos,
            Domain::Fors(0, 2515),
            group.get(..16).ok_or("field")?,
            &[],
        )
        .map_err(|_| "leaf")?;
    matches_node(&leaf, "2ac71cc6bb6e0bec6f15ffe285b0c83a")?;
    let parent = key
        .path(
            pos,
            2515,
            leaf,
            group.get(16..32).ok_or("sibling")?,
            Domain::Fors,
        )
        .map_err(|_| "parent")?;
    matches_node(&parent, "441fffcba3d811f7ec2ddb1abef31a88")?;
    let root = key.fors_root(pos, 2515, group).map_err(|_| "root")?;
    matches_node(&root, "576e812284177daa291496c4da7835f5")?;
    let fors = key
        .fors_pk(pos, md, sig.fors(), &p)
        .map_err(|_| "FORS key")?;
    matches_node(&fors, "1eee6e2c39434a9014b1200cd41d1f77")?;
    let top = key
        .root_from_signature(&sig, v.ctx(), v.message())
        .map_err(|_| "hypertree")?;
    matches_node(&top, "daa7832bebb35cb1d7eb22d569547180")
}

#[test]
fn public_input_changes() -> Check {
    let mut v = acvp::shake128s()?;
    let set = SlhDsa::Shake(S128);
    assert_eq!(set.verify(&v.pk, v.message(), v.ctx(), &v.sig), Ok(true));
    for ctx in [&[][..], &[0; 255], &[0; 256]] {
        assert_eq!(set.verify(&v.pk, v.message(), ctx, &v.sig), Ok(false));
    }
    assert_eq!(
        SlhDsa::Sha2(S128).verify(&v.pk, v.message(), v.ctx(), &v.sig),
        Ok(false)
    );
    for offset in [0, 16, 32, 2928, 3488, 7855] {
        *v.sig.get_mut(offset).ok_or("field")? ^= 1;
        assert_eq!(
            set.verify(&v.pk, v.message(), v.ctx(), &v.sig),
            Ok(false),
            "offset {offset}"
        );
        *v.sig.get_mut(offset).ok_or("field")? ^= 1;
    }
    v.message[0] ^= 1;
    assert_eq!(set.verify(&v.pk, v.message(), v.ctx(), &v.sig), Ok(false));
    v.message[0] ^= 1;
    v.ctx[0] ^= 1;
    assert_eq!(set.verify(&v.pk, v.message(), v.ctx(), &v.sig), Ok(false));
    v.ctx[0] ^= 1;
    for offset in [0, 16] {
        *v.pk.get_mut(offset).ok_or("key")? ^= 1;
        assert_eq!(set.verify(&v.pk, v.message(), v.ctx(), &v.sig), Ok(false));
        *v.pk.get_mut(offset).ok_or("key")? ^= 1;
    }
    Ok(())
}

#[test]
fn exact_input_lengths() -> Check {
    let v = acvp::shake128s()?;
    let verify = |pk: &[u8], sig: &[u8]| SlhDsa::Shake(S128).verify(pk, v.message(), v.ctx(), sig);
    let mut pk = [0; 33];
    pk[..32].copy_from_slice(&v.pk);
    let mut sig = [0; 7857];
    sig[..7856].copy_from_slice(&v.sig);
    assert_eq!(verify(&v.pk[..31], &v.sig), Ok(false));
    assert_eq!(verify(&pk, &v.sig), Ok(false));
    assert_eq!(verify(&v.pk, &v.sig[..7855]), Ok(false));
    assert_eq!(verify(&v.pk, &sig), Ok(false));
    Ok(())
}
