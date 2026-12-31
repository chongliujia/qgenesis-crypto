//! Bind two Cargo inventories and a local rebuild to one public review tree (C88).

use crate::{Result, evidence, reproduce, review, sbom, scratch::Scratch};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

const LIMIT: usize = 16 * 1024;
const REVIEW: &str = "review.json";
const CORE: &str = "core.cdx.json";
const TOOLS: &str = "tools.cdx.json";

#[derive(PartialEq)]
struct Inputs {
    review: Vec<u8>,
    core: Vec<u8>,
    tools: Vec<u8>,
}

fn inputs() -> Result<Inputs> {
    Ok(Inputs {
        review: review::snapshot(Path::new("."))?,
        core: sbom::encode("core")?,
        tools: sbom::encode("tools")?,
    })
}

fn bind(before: &Inputs, reproduction: Value, after: &Inputs) -> Result<Vec<u8>> {
    if before != after {
        return Err("review or dependency inventories changed during reproduction".into());
    }
    let temp = Scratch::new()?;
    for (name, data) in [
        (REVIEW, &before.review),
        (CORE, &before.core),
        (TOOLS, &before.tools),
    ] {
        fs::write(temp.path().join(name), data)?;
    }
    let hashes = evidence::hashes(temp.path(), &[REVIEW, CORE, TOOLS])?;
    let digest = hashes.get(REVIEW).ok_or("missing review hash")?;
    if reproduction.get("schema").and_then(Value::as_str) != Some("qgenesis.reproduce.v1")
        || reproduction.get("builds").and_then(Value::as_u64) != Some(2)
        || reproduction.get("review_sha256").and_then(Value::as_str) != Some(digest.as_str())
        || !reproduction.get("build").is_some_and(Value::is_object)
        || !reproduction.get("artifact").is_some_and(Value::is_object)
    {
        return Err("reproduction does not cover this review snapshot".into());
    }
    let mut data = serde_json::to_vec(&json!({
        "schema":"qgenesis.candidate.v1",
        "sha256":hashes,
        "reproduction":reproduction
    }))?;
    data.push(b'\n');
    if data.len() > LIMIT {
        return Err("candidate report exceeds limit".into());
    }
    Ok(data)
}

fn report() -> Result<Vec<u8>> {
    let first = inputs()?;
    let reproduction = reproduce::report()?;
    bind(&first, reproduction, &inputs()?)
}

// We never interpret a supplied report as JSON or extract paths from it.
fn check(input: impl Read, recompute: impl FnOnce() -> Result<Vec<u8>>) -> Result<()> {
    let mut data = Vec::new();
    input
        .take(u64::try_from(LIMIT)? + 1)
        .read_to_end(&mut data)?;
    let line = data.strip_suffix(b"\n").ok_or("expected a final LF")?;
    if data.len() > LIMIT || line.is_empty() || line.iter().any(|c| matches!(c, b'\r' | b'\n')) {
        return Err("expected a single bounded report".into());
    }
    if data != recompute()? {
        return Err("candidate report differs from local reproduction".into());
    }
    Ok(())
}

pub(crate) fn run(mode: Option<&str>) -> Result<()> {
    match mode {
        Some("check") => check(io::stdin().lock(), report),
        None => {
            let data = report()?;
            let mut out = io::stdout().lock();
            out.write_all(&data)?;
            out.flush()?;
            Ok(())
        }
        Some(_) => Err("usage: cargo xtask candidate [check]".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Inputs {
        Inputs {
            review: b"abc".to_vec(),
            core: b"a".to_vec(),
            tools: b"b".to_vec(),
        }
    }

    #[test]
    fn review_binding() -> Result<()> {
        let local = fixture();
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let reproduction = json!({"schema":"qgenesis.reproduce.v1","builds":2,"review_sha256":digest,"artifact":{"bytes":10},"build":{"profile":"release"}});
        let bytes = bind(&local, reproduction.clone(), &local)?;
        check(bytes.as_slice(), || Ok(bytes.clone()))?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            doc.get("schema").ok_or("missing schema")?,
            "qgenesis.candidate.v1"
        );
        assert_eq!(doc.get("reproduction"), Some(&reproduction));
        assert_eq!(
            doc.get("sha256")
                .and_then(|v| v.get(REVIEW))
                .ok_or("missing digest")?,
            digest
        );
        assert_eq!(
            doc.get("sha256")
                .and_then(|v| v.get(CORE))
                .ok_or("missing digest")?,
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
        );
        assert_eq!(
            doc.get("sha256")
                .and_then(|v| v.get(TOOLS))
                .ok_or("missing digest")?,
            "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"
        );
        for (field, value) in [
            ("schema", json!("other")),
            ("builds", json!(1)),
            ("artifact", Value::Null),
            ("build", Value::Null),
            ("review_sha256", json!("0".repeat(64))),
            ("extra", json!("x".repeat(LIMIT))),
        ] {
            let mut wrong = reproduction.clone();
            wrong
                .as_object_mut()
                .ok_or("expected object")?
                .insert(field.to_owned(), value);
            assert!(bind(&local, wrong, &local).is_err());
        }
        for changed in [
            Inputs {
                review: vec![],
                ..fixture()
            },
            Inputs {
                core: vec![],
                ..fixture()
            },
            Inputs {
                tools: vec![],
                ..fixture()
            },
        ] {
            assert!(bind(&local, reproduction.clone(), &changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn check_requires_exact_bytes() -> Result<()> {
        let expected = b"{\"a\":1}\n";
        let ok = || Ok(expected.to_vec());
        check(expected.as_slice(), ok)?;
        for bad in [
            "",
            "\n",
            "{}\n",
            "{\"a\":1}",
            "{\"a\":1}\r\n",
            "{\"a\":1}\n\n",
            "{\"a\":2}\n",
            "{\"a\":1,\"a\":1}\n",
            "{\"a\": 1}\n",
        ] {
            assert!(check(bad.as_bytes(), ok).is_err());
        }
        assert!(check(expected.as_slice(), || Err("build failed".into())).is_err());
        assert!(run(Some("other")).is_err());
        Ok(())
    }

    #[test]
    fn bounded_read() -> Result<()> {
        let exact = format!("{}\n", "x".repeat(LIMIT - 1));
        check(exact.as_bytes(), || Ok(exact.as_bytes().to_vec()))?;
        let large = format!("x{exact}");
        assert!(check(large.as_bytes(), || Ok(large.as_bytes().to_vec())).is_err());
        let mut stream = io::Cursor::new(vec![0; LIMIT * 2]);
        assert!(check(&mut stream, || Ok(vec![])).is_err());
        assert_eq!(stream.position(), u64::try_from(LIMIT)? + 1);
        Ok(())
    }
}
