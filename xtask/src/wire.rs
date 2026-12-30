//! Offline length estimates for application records on an established TLS 1.3 connection.

use crate::Result;
use std::io::{self, Write};

struct Budget {
    records: u128,
    stream: u128,
    payload: u128,
    segments: u128,
    last: u128,
}

fn decimal(s: &str) -> Result<u128> {
    if !(1..=20).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected 1 to 20 unsigned decimal digits".into());
    }
    Ok(u128::from(s.parse::<u64>()?))
}

fn budget(args: &[String]) -> Result<Budget> {
    let [version, mtu, options, data] = args else {
        return Err(
            "usage: cargo xtask wire <ipv4|ipv6> <mtu> <tcp-options-bytes> <application-bytes>"
                .into(),
        );
    };
    let (ip, min_mtu) = match version.as_str() {
        "ipv4" => (20, 68),
        "ipv6" => (40, 1280),
        _ => return Err("expected ipv4 or ipv6".into()),
    };
    let mtu = decimal(mtu)?;
    if !(min_mtu..=65_535).contains(&mtu) {
        return Err(format!("expected {version} MTU in {min_mtu}..=65535").into());
    }
    let options = decimal(options)?;
    if options > 40 || !options.is_multiple_of(4) {
        return Err("padded TCP options must be a multiple of 4 in 0..=40".into());
    }
    let headers = ip + 20 + options;
    if mtu <= headers {
        return Err("MTU leaves no room for TCP payload".into());
    }
    let payload = mtu - headers;
    let data = decimal(data)?;
    // 5 outer bytes, 1 inner content type and 16 AES-GCM tag bytes per
    // unpadded record. At most 2^50 records, hence stream < 2^65.
    let records = data.div_ceil(16_384);
    let stream = data + records * (5 + 1 + 16);
    // TCP may carry the end of one record and the start of the next together.
    let segments = stream.div_ceil(payload);
    let last = if stream == 0 {
        0
    } else {
        (stream - 1) % payload + 1
    };
    Ok(Budget {
        records,
        stream,
        payload,
        segments,
        last,
    })
}

pub(super) fn run(args: &[String]) -> Result<()> {
    let b = budget(args)?;
    writeln!(
        io::stdout().lock(),
        "model=ideal tls_records={} tls_stream_bytes={} tcp_payload_limit={} min_segments={} last_payload_bytes={}",
        b.records,
        b.stream,
        b.payload,
        b.segments,
        b.last
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_and_header_budgets() -> Result<()> {
        for (version, options, payload, last) in [
            ("ipv4", "0", 1460, 411),
            ("ipv4", "12", 1448, 435),
            ("ipv6", "0", 1440, 451),
            ("ipv6", "40", 1400, 531),
        ] {
            let b = budget(&[version, "1500", options, "3309"].map(String::from))?;
            assert_eq!((b.records, b.stream), (1, 3331));
            assert_eq!((b.payload, b.segments, b.last), (payload, 3, last));
        }
        let b = budget(&["ipv6", "1500", "12", "16385"].map(String::from))?;
        assert_eq!(
            (b.records, b.stream, b.segments, b.last),
            (2, 16429, 12, 721)
        );
        Ok(())
    }

    #[test]
    fn record_and_segment_boundaries() -> Result<()> {
        for (data, records, stream, segments, last) in [
            ("0", 0, 0, 0, 0),
            ("1", 1, 23, 1, 23),
            ("1438", 1, 1460, 1, 1460),
            ("1439", 1, 1461, 2, 1),
            ("16383", 1, 16405, 12, 345),
            ("16384", 1, 16406, 12, 346),
            ("16385", 2, 16429, 12, 369),
            (
                "18446744073709551615",
                1 << 50,
                18_471_513_871_660_089_343,
                12_651_721_829_904_171,
                1143,
            ),
        ] {
            let b = budget(&["ipv4", "1500", "0", data].map(String::from))?;
            assert_eq!((b.records, b.stream), (records, stream));
            assert_eq!((b.segments, b.last), (segments, last));
        }
        for (version, mtu, options, limit) in [
            ("ipv4", "68", "24", 4),
            ("ipv4", "81", "40", 1),
            ("ipv6", "1280", "0", 1220),
            ("ipv6", "65535", "0", 65475),
        ] {
            let b = budget(&[version, mtu, options, "1"].map(String::from))?;
            assert_eq!(b.payload, limit);
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(run(&[]).is_err());
        assert!(run(&["ipv4", "1500", "0", "1", "extra"].map(String::from)).is_err());
        for args in [
            ["ip", "1500", "0", "0"],
            ["ipv4", "67", "0", "1"],
            ["ipv6", "1279", "0", "1"],
            ["ipv4", "65536", "0", "1"],
            ["ipv4", "68", "28", "1"],
            ["ipv4", "68", "40", "1"],
            ["ipv4", "1500", "44", "1"],
            ["ipv4", "1500", "3", "1"],
            ["ipv4", "1500", "-4", "1"],
            ["ipv4", "+1500", "0", "1"],
            ["ipv4", "1500", "0", ""],
            ["ipv4", "1500", "0", "1.5"],
            ["ipv4", "1500", "0", "18446744073709551616"],
            ["ipv4", "1500", "0", "000000000000000000000"],
        ] {
            assert!(run(&args.map(String::from)).is_err(), "{args:?}");
        }
    }
}
