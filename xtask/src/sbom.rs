//! Deterministic CycloneDX 1.6 inventories of two frozen Cargo graphs (Chapter 085).

use crate::Result;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const FILE_LIMIT: u64 = 128 * 1024;
const METADATA_LIMIT: u64 = 2 * 1024 * 1024;
const OUTPUT_LIMIT: usize = 256 * 1024;

struct Workspace {
    manifest: &'static str,
    name: &'static str,
    kind: &'static str,
    direct: &'static [&'static str],
}

fn workspace(scope: &str) -> Result<Workspace> {
    match scope {
        "core" => Ok(Workspace {
            manifest: "Cargo.toml",
            name: "qgenesis-crypto",
            kind: "library",
            direct: &[],
        }),
        "tools" => Ok(Workspace {
            manifest: "xtask/Cargo.toml",
            name: "qgenesis-xtask",
            kind: "application",
            direct: &["serde_json", "toml"],
        }),
        _ => Err("expected sbom core or sbom tools".into()),
    }
}

fn bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(limit + 1).read_to_end(&mut data)?;
    if u64::try_from(data.len())? > limit {
        return Err("SBOM input exceeds size limit".into());
    }
    Ok(data)
}

fn metadata(manifest: &Path) -> Result<Value> {
    let mut child = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--frozen",
            "--all-features",
            "--manifest-path",
        ])
        .arg(manifest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let raw = child
        .stdout
        .take()
        .ok_or_else(|| "missing Cargo output".into())
        .and_then(|out| bounded(out, METADATA_LIMIT));
    if raw.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let raw = raw?;
    if !status.success() {
        return Err(format!("frozen Cargo metadata failed with {status}").into());
    }
    Ok(serde_json::from_slice(&raw)?)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing Cargo string {key}").into())
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value]> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing Cargo array {key}").into())
}

fn index<'a>(entries: &'a [Value], key: &str) -> Result<BTreeMap<&'a str, &'a Value>> {
    if !(1..=64).contains(&entries.len()) {
        return Err("invalid Cargo package count".into());
    }
    let mut by_key = BTreeMap::new();
    for entry in entries {
        if by_key.insert(text(entry, key)?, entry).is_some() {
            return Err(format!("duplicate Cargo {key}").into());
        }
    }
    Ok(by_key)
}

fn component(ws: &Workspace, manifest: &Path, package: &Value, locked: &Value) -> Result<Value> {
    let name = text(package, "name")?;
    let version = text(package, "version")?;
    let license = text(package, "license")?;
    if version != text(locked, "version")?
        || name.len() > 64
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        || version.len() > 64
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(&c))
        || !matches!(
            license,
            "MIT"
                | "MIT OR Apache-2.0"
                | "Apache-2.0 OR MIT"
                | "Unlicense OR MIT"
                | "(MIT OR Apache-2.0) AND Unicode-3.0"
        )
    {
        return Err("invalid package name, version or unreviewed SPDX expression".into());
    }
    if name == ws.name {
        if package.get("source") != Some(&Value::Null)
            || Path::new(text(package, "manifest_path")?) != manifest
            || locked.get("source").is_some()
            || locked.get("checksum").is_some()
            || package.get("checksum").is_some_and(|c| !c.is_null())
        {
            return Err("expected local root without an archive".into());
        }
        return Ok(json!({
            "type": ws.kind, "name": name, "version": version,
            "bom-ref": format!("local:{name}@{version}"),
            "licenses": [{"expression": license}]
        }));
    }
    let checksum = text(locked, "checksum")?;
    if text(package, "source")? != REGISTRY
        || text(locked, "source")? != REGISTRY
        || checksum.len() != 64
        || !checksum
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || package.get("checksum").is_some_and(|c| c != checksum)
    {
        return Err("invalid crates.io source or SHA-256".into());
    }
    let purl = format!("pkg:cargo/{name}@{}", version.replace('+', "%2B"));
    Ok(json!({
        "type": "library", "name": name, "version": version, "bom-ref": purl, "purl": purl,
        "licenses": [{"expression": license}], "hashes": [{"alg": "SHA-256", "content": checksum}]
    }))
}

type Edges<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

fn edges<'a>(
    ws: &Workspace,
    graph: &'a Value,
    locks: &BTreeMap<&'a str, &Value>,
) -> Result<Edges<'a>> {
    let ids = index(array(graph, "packages")?, "id")?;
    let resolve = graph.get("resolve").ok_or("missing Cargo resolution")?;
    let nodes = index(array(resolve, "nodes")?, "id")?;
    let root = text(resolve, "root")?;
    if array(graph, "workspace_members")? != [root]
        || ids.get(root).and_then(|p| p.get("name")) != Some(&json!(ws.name))
        || !ids.keys().eq(nodes.keys())
    {
        return Err("unexpected Cargo root or nodes".into());
    }
    let mut result = Edges::new();
    for (id, node) in nodes {
        let name = text(ids.get(id).ok_or("unknown package ID")?, "name")?;
        let locked = locks.get(name).ok_or("unlocked package")?;
        let lookup = |id: &str| text(ids.get(id).ok_or("unknown dependency ID")?, "name");
        let dependencies = array(node, "dependencies")?;
        let direct = dependencies
            .iter()
            .map(|entry| lookup(entry.as_str().ok_or("invalid dependency ID")?))
            .collect::<Result<BTreeSet<_>>>()?;
        let deps = array(node, "deps")?;
        let targets = deps
            .iter()
            .map(|dep| lookup(text(dep, "pkg")?))
            .collect::<Result<BTreeSet<_>>>()?;
        let expected = if locked.get("dependencies").is_some() {
            array(locked, "dependencies")?
        } else {
            &[]
        };
        let declared = expected
            .iter()
            .map(Value::as_str)
            .collect::<Option<BTreeSet<_>>>()
            .ok_or("invalid locked dependency")?;
        if direct.contains(name)
            || direct.len() != dependencies.len()
            || targets != direct
            || targets.len() != deps.len()
            || expected.len() != direct.len()
            || declared != direct
            || (name == ws.name && !direct.iter().copied().eq(ws.direct.iter().copied()))
        {
            return Err("inconsistent direct dependencies".into());
        }
        result.insert(name, direct);
    }
    let mut reached = BTreeSet::new();
    let mut pending = vec![ws.name];
    while let Some(name) = pending.pop() {
        if reached.insert(name) {
            pending.extend(result.get(name).ok_or("unresolved package")?);
        }
    }
    if reached.len() != locks.len() {
        return Err("unreachable Cargo package".into());
    }
    Ok(result)
}

fn render(ws: &Workspace, manifest: &Path, lock: &Value, graph: &Value) -> Result<Vec<u8>> {
    if lock.get("version").and_then(Value::as_u64) != Some(4)
        || graph.get("version").and_then(Value::as_u64) != Some(1)
    {
        return Err("unsupported Cargo lockfile or metadata version".into());
    }
    let locks = index(array(lock, "package")?, "name")?;
    let packages = index(array(graph, "packages")?, "name")?;
    if !locks.keys().eq(packages.keys()) {
        return Err("lockfile and metadata package sets differ".into());
    }
    let mut components = BTreeMap::new();
    for (name, package) in packages {
        let locked = locks.get(name).ok_or("unlocked package")?;
        components.insert(name, component(ws, manifest, package, locked)?);
    }
    let reference = |name: &str| text(components.get(name).ok_or("missing component")?, "bom-ref");
    let mut dependencies = Vec::new();
    for (name, direct) in edges(ws, graph, &locks)? {
        let refs = direct
            .into_iter()
            .map(reference)
            .collect::<Result<Vec<_>>>()?;
        dependencies.push(json!({"ref": reference(name)?, "dependsOn": refs}));
    }
    let root = components.remove(ws.name).ok_or("missing SBOM root")?;
    let document = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": root,
            "properties": [
                {"name": "qgenesis:manifest", "value": ws.manifest},
                {"name": "qgenesis:scope", "value": "Cargo resolution, all features and platforms. Excludes toolchain and system packages. Does not describe linked artifacts."}
            ]
        },
        "components": components.into_values().collect::<Vec<_>>(),
        "dependencies": dependencies
    });
    let mut encoded = serde_json::to_vec(&document)?;
    encoded.push(b'\n');
    if encoded.len() > OUTPUT_LIMIT {
        return Err("SBOM exceeds size limit".into());
    }
    Ok(encoded)
}

pub(crate) fn encode(scope: &str) -> Result<Vec<u8>> {
    let ws = workspace(scope)?;
    let manifest = Path::new(ws.manifest);
    let lockfile = manifest.with_extension("lock");
    if scope == "tools" && !Path::new("xtask").symlink_metadata()?.is_dir() {
        return Err("expected regular xtask directory".into());
    }
    for path in [manifest, &lockfile] {
        let stat = path.symlink_metadata()?;
        if !stat.is_file() || stat.len() > FILE_LIMIT {
            return Err("expected regular Cargo inputs of at most 128 KiB".into());
        }
    }
    let lock = bounded(fs::File::open(lockfile)?, FILE_LIMIT)?;
    let parsed = toml::from_str(std::str::from_utf8(&lock)?)?;
    let path = manifest.canonicalize()?;
    render(&ws, &path, &parsed, &metadata(&path)?)
}

pub(crate) fn run(scope: &str) -> Result<()> {
    let bytes = encode(scope)?;
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    Ok(out.flush()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, Value) {
        let lock = json!({"version":4, "package":[
            {"name":"qgenesis-xtask","version":"0.1.0","dependencies":["toml","serde_json"]},
            {"name":"toml","version":"1.2.3+spec-1.1.0","source":REGISTRY,"checksum":"a".repeat(64),"dependencies":["indexmap"]},
            {"name":"serde_json","version":"1.0.157","source":REGISTRY,"checksum":"b".repeat(64)},
            {"name":"indexmap","version":"2.15.0","source":REGISTRY,"checksum":"c".repeat(64)}
        ]});
        let graph = json!({
            "version":1,"workspace_members":["local-id"],
            "packages":[
                {"id":"local-id","name":"qgenesis-xtask","version":"0.1.0","source":null,
                    "manifest_path":"/private/xtask/Cargo.toml","license":"MIT"},
                {"id":"t","name":"toml","version":"1.2.3+spec-1.1.0","source":REGISTRY,"license":"MIT OR Apache-2.0"},
                {"id":"s","name":"serde_json","version":"1.0.157","source":REGISTRY,"license":"MIT OR Apache-2.0"},
                {"id":"i","name":"indexmap","version":"2.15.0","source":REGISTRY,"license":"Apache-2.0 OR MIT"}
            ],
            "resolve":{"root":"local-id","nodes":[
                {"id":"t","dependencies":["i"],"deps":[{"pkg":"i"}]},
                {"id":"local-id","dependencies":["t","s"],"deps":[{"pkg":"s"},{"pkg":"t"}]},
                {"id":"s","dependencies":[],"deps":[]},
                {"id":"i","dependencies":[],"deps":[]}
            ]}
        });
        (lock, graph)
    }

    fn replace(value: &mut Value, path: &str, new: Value) -> Result<()> {
        *value.pointer_mut(path).ok_or("fixture pointer missing")? = new;
        Ok(())
    }

    fn tools(lock: &Value, graph: &Value) -> Result<Vec<u8>> {
        render(
            &workspace("tools")?,
            Path::new("/private/xtask/Cargo.toml"),
            lock,
            graph,
        )
    }

    #[test]
    fn core_has_one_explicit_leaf() -> Result<()> {
        let lock: Value = toml::from_str(
            "version = 4\n[[package]]\nname = 'qgenesis-crypto'\nversion = '0.1.0'",
        )?;
        let graph = json!({
            "version":1,"workspace_members":["root"],
            "packages":[{"id":"root","name":"qgenesis-crypto","version":"0.1.0","license":"MIT",
                "source":null,"manifest_path":"/private/Cargo.toml"}],
            "resolve":{"root":"root","nodes":[{"id":"root","deps":[],"dependencies":[]}]}
        });
        let data = render(
            &workspace("core")?,
            Path::new("/private/Cargo.toml"),
            &lock,
            &graph,
        )?;
        let bom: Value = serde_json::from_slice(&data)?;
        assert_eq!(bom.get("bomFormat"), Some(&json!("CycloneDX")));
        assert_eq!(bom.get("specVersion"), Some(&json!("1.6")));
        assert_eq!(
            bom.pointer("/metadata/component"),
            Some(&json!({
                "bom-ref":"local:qgenesis-crypto@0.1.0","name":"qgenesis-crypto","version":"0.1.0",
                "type":"library","licenses":[{"expression":"MIT"}]
            }))
        );
        assert_eq!(bom.get("components"), Some(&json!([])));
        assert_eq!(
            bom.get("dependencies"),
            Some(&json!([{"ref":"local:qgenesis-crypto@0.1.0","dependsOn":[]}]))
        );
        Ok(())
    }

    #[test]
    fn tools_preserve_versions_hashes_licenses_and_edges() -> Result<()> {
        let (mut lock, mut graph) = fixture();
        let data = tools(&lock, &graph)?;
        let line = std::str::from_utf8(&data)?
            .strip_suffix('\n')
            .ok_or("missing LF")?;
        assert!(
            !line.contains(['\n', '\r'])
                && !line.contains("/private")
                && !line.contains("local-id")
        );
        let bom: Value = serde_json::from_str(line)?;
        assert_eq!(
            bom.pointer("/metadata/component/type"),
            Some(&json!("application"))
        );
        let toml = "pkg:cargo/toml@1.2.3%2Bspec-1.1.0";
        assert_eq!(
            bom.pointer("/components/2"),
            Some(&json!({
                "type":"library","name":"toml","version":"1.2.3+spec-1.1.0","bom-ref":toml,"purl":toml,
                "hashes":[{"alg":"SHA-256","content":"a".repeat(64)}],"licenses":[{"expression":"MIT OR Apache-2.0"}]
            }))
        );
        let indexmap = "pkg:cargo/indexmap@2.15.0";
        let serde = "pkg:cargo/serde_json@1.0.157";
        assert_eq!(
            bom.get("dependencies"),
            Some(&json!([
                {"ref":indexmap,"dependsOn":[]},
                {"ref":"local:qgenesis-xtask@0.1.0","dependsOn":[serde,toml]},
                {"ref":serde,"dependsOn":[]},
                {"ref":toml,"dependsOn":[indexmap]}
            ]))
        );
        replace(
            &mut graph,
            "/packages/0/manifest_path",
            json!("/other/xtask/Cargo.toml"),
        )?;
        replace(
            &mut graph,
            "/resolve/nodes/1/dependencies",
            json!(["s", "t"]),
        )?;
        for (doc, pointer) in [(&mut lock, "/package"), (&mut graph, "/packages")] {
            doc.pointer_mut(pointer)
                .and_then(Value::as_array_mut)
                .ok_or("missing package list")?
                .reverse();
        }
        let moved = render(
            &workspace("tools")?,
            Path::new("/other/xtask/Cargo.toml"),
            &lock,
            &graph,
        )?;
        assert_eq!(moved, data);
        Ok(())
    }

    #[test]
    fn reject_inconsistent_packages_and_sources() -> Result<()> {
        let (lock, graph) = fixture();
        for (path, value) in [
            ("/version", json!(3)),
            ("/package/0/name", json!("different")),
            ("/package/1/version", json!("1.2.3")),
            ("/package/2/name", json!("toml")),
            ("/package/1/source", json!("git+untrusted")),
            ("/package/1/checksum", json!("ff")),
            ("/package/1/checksum", json!("G".repeat(64))),
            ("/package/1/checksum", Value::Null),
        ] {
            let mut bad = lock.clone();
            replace(&mut bad, path, value)?;
            assert!(tools(&bad, &graph).is_err(), "{path}");
        }
        for (path, value) in [
            ("/version", json!(2)),
            ("/packages/0/manifest_path", json!("/other/Cargo.toml")),
            ("/packages/0/source", json!(REGISTRY)),
            ("/packages/1/source", Value::Null),
            ("/packages/1/license", json!("/private/unreviewed")),
            ("/packages/2/version", json!("1.0.156")),
            ("/packages/2/id", json!("t")),
        ] {
            let mut bad = graph.clone();
            replace(&mut bad, path, value)?;
            assert!(tools(&lock, &bad).is_err(), "{path}");
        }
        let mut bad = graph;
        bad.pointer_mut("/packages/2")
            .and_then(Value::as_object_mut)
            .ok_or("missing serde")?
            .insert("checksum".into(), json!("a".repeat(64)));
        assert!(tools(&lock, &bad).is_err());
        Ok(())
    }

    #[test]
    fn reject_incomplete_or_detached_graphs() -> Result<()> {
        let (mut lock, mut graph) = fixture();
        for (path, value) in [
            ("/workspace_members", json!(["local-id", "s"])),
            ("/resolve/root", json!("s")),
            ("/resolve/nodes/1/id", json!("t")),
            ("/resolve/nodes/1/dependencies", json!(["s", "missing"])),
            ("/resolve/nodes/1/dependencies", json!(["s", "t", "t"])),
            ("/resolve/nodes/1/deps", json!([{"pkg":"s"}])),
            ("/resolve/nodes/0/deps/0/pkg", json!("s")),
        ] {
            let mut bad = graph.clone();
            replace(&mut bad, path, value)?;
            assert!(tools(&lock, &bad).is_err(), "{path}");
        }
        // Even with all three descriptions in agreement, toml cannot depend
        // on itself and xtask cannot gain a direct edge to indexmap.
        for (package, node, names, ids, deps) in [
            (
                1,
                0,
                json!(["indexmap", "toml"]),
                json!(["i", "t"]),
                json!([{"pkg":"i"}, {"pkg":"t"}]),
            ),
            (
                0,
                1,
                json!(["indexmap", "serde_json", "toml"]),
                json!(["i", "s", "t"]),
                json!([{"pkg":"i"}, {"pkg":"s"}, {"pkg":"t"}]),
            ),
        ] {
            let mut changed = lock.clone();
            let mut bad = graph.clone();
            replace(
                &mut changed,
                &format!("/package/{package}/dependencies"),
                names,
            )?;
            replace(
                &mut bad,
                &format!("/resolve/nodes/{node}/dependencies"),
                ids,
            )?;
            replace(&mut bad, &format!("/resolve/nodes/{node}/deps"), deps)?;
            assert!(tools(&changed, &bad).is_err(), "node {node}");
        }
        replace(&mut lock, "/package/1/dependencies", json!([]))?;
        assert!(tools(&lock, &graph).is_err());
        // Both descriptions now agree, but indexmap is detached from the root.
        replace(&mut graph, "/resolve/nodes/0/dependencies", json!([]))?;
        replace(&mut graph, "/resolve/nodes/0/deps", json!([]))?;
        assert!(tools(&lock, &graph).is_err());
        Ok(())
    }

    #[test]
    fn reject_unknown_scopes_and_excess_input() -> Result<()> {
        for scope in ["", "Core", "../Cargo.toml", "all"] {
            assert!(encode(scope).is_err());
        }
        assert_eq!(bounded(&b"abc"[..], 3)?, b"abc");
        assert!(bounded(&b"abcd"[..], 3).is_err());
        let too_many: Vec<_> = (0..65).map(|n| json!({"id": n.to_string()})).collect();
        assert!(index(&too_many, "id").is_err());
        assert!(index(too_many.get(..64).ok_or("missing test data")?, "id").is_ok());
        Ok(())
    }
}
