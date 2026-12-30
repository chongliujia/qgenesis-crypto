//! Compare canonical v1 manifests as data. Only snapshot() visits the tree.

use super::{ENTRIES, FILES, MANIFEST, TREES, component, included, read_manifest, snapshot};
use crate::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::Path,
};

type Files<'a> = BTreeMap<&'a str, &'a str>;

fn parse(bytes: &[u8]) -> Result<Files<'_>> {
    let body = bytes
        .strip_prefix(b"{\"files\":")
        .and_then(|rest| rest.strip_suffix(b",\"schema\":\"qgenesis.review.v1\"}\n"))
        .ok_or("expected a canonical qgenesis.review.v1 manifest")?;
    let files: Files<'_> = serde_json::from_slice(body).map_err(|_| "invalid review files")?;
    // A map silently merges duplicate keys. Require the unique, sorted
    // representation, including every original byte of the file mapping.
    if files.len() > ENTRIES || serde_json::to_vec(&files)? != body {
        return Err("oversized or noncanonical review files".into());
    }
    if !FILES.iter().all(|name| files.contains_key(name)) || !files.contains_key(MANIFEST) {
        return Err("missing required review file".into());
    }
    let mut dirs = BTreeSet::new();
    for (&name, &digest) in &files {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err("invalid review SHA-256".into());
        }
        if FILES.contains(&name) {
            continue;
        }
        if name.len() > 200 || name.split('/').count() > 8 || !included(name) {
            return Err("unsupported review file".into());
        }
        // Walk lexical components only. Count implied directories exactly
        // once and reject a file which is also an ancestor of another file.
        let mut path = name;
        loop {
            let (parent, leaf) = path.rsplit_once('/').ok_or("outside review scope")?;
            if !component(leaf) || files.contains_key(parent) {
                return Err("invalid review path".into());
            }
            if TREES.contains(&parent) {
                break;
            }
            dirs.insert(parent);
            if files.len() + dirs.len() > ENTRIES {
                return Err("too many review inputs".into());
            }
            path = parent;
        }
    }
    Ok(files)
}

fn category(path: &str) -> &'static str {
    if path.starts_with("src/") {
        "implementation"
    } else if path.starts_with("tests/") {
        "tests"
    } else if path.starts_with("xtask/src/") || path.starts_with(".github/") {
        "gates"
    } else if path.starts_with("docs/")
        || path.starts_with("specs/")
        || matches!(path, "README.md" | "SECURITY.md" | "LICENSE")
    {
        "docs"
    } else {
        "config"
    }
}

pub(super) fn report(root: &Path, input: impl Read, mut output: impl Write) -> Result<()> {
    let baseline = read_manifest(input)?;
    let old = parse(&baseline)?;
    let current = snapshot(root)?;
    let new = parse(&current)?;
    let paths: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
    let (mut added, mut modified, mut deleted) = (0, 0, 0);
    writeln!(output, "For review only. No approval granted.")?;
    writeln!(output, "status category path old_sha256 new_sha256")?;
    for path in paths {
        let before = old.get(path).copied();
        let after = new.get(path).copied();
        if before == after {
            continue;
        }
        let status = if before.is_none() {
            added += 1;
            'A'
        } else if after.is_none() {
            deleted += 1;
            'D'
        } else {
            modified += 1;
            'M'
        };
        writeln!(
            output,
            "{status} {} {path} {} {}",
            category(path),
            before.unwrap_or("-"),
            after.unwrap_or("-")
        )?;
    }
    writeln!(
        output,
        "added={added} modified={modified} deleted={deleted}"
    )?;
    output.flush()?;
    Ok(())
}
