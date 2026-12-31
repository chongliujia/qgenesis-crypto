//! Compile private consumers in the real crate root, without exposing the API.

use crate::{Result, diagnostics::check as diagnostics, scratch::Scratch};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn compile(probe: &str, expected: Option<&str>) -> Result<()> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../src");
    let dir = Scratch::new()?;
    let root = fs::read_to_string(src.join("lib.rs"))?;
    // stdin uses the working directory for mod declarations. Compile the
    // unmodified library plus a sibling function with normal crate visibility.
    let mut child = Command::new("rustc")
        .current_dir(src)
        .args([
            "--crate-name",
            "key_probe",
            "--edition=2024",
            "--crate-type=lib",
            "--emit=metadata",
            "--error-format=json",
            "--out-dir",
        ])
        .arg(dir.path())
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing rustc stdin")?;
    let written = writeln!(input, "{root}\n{probe}");
    drop(input);
    let output = child.wait_with_output()?;
    written?;
    diagnostics(output.status.code(), &output.stderr, expected).map(drop)
}

#[test]
fn verified_borrow_is_exclusive() -> Result<()> {
    let check = |actions: &str, expected| {
        let probe = format!(
            r#"
            fn consume(slot: &mut verification::KeySlot<'_>, body: &mut [u8; 114], sig: &[u8])
                -> Result<usize, verification::Error>
            {{
                let verified = slot.verify(12, b"QGX/TX/v1", body, sig)?;
                {actions}
                Ok(length)
            }}
        "#
        );
        compile(&probe, expected)
    };
    let read = "let length = verified.message().len();";
    let revoke = "slot.change(4, verification::Action::Revoke)?;";
    let write = "body[0] = 0;";
    check(&format!("{read} {revoke} {write}"), None)?;
    check(&format!("{revoke} {read}"), Some("E0499"))?;
    check(&format!("{write} {read}"), Some("E0506"))
}

#[test]
fn slot_cannot_be_duplicated() -> Result<()> {
    for bound in ["Copy", "Clone"] {
        let probe = format!(
            "fn duplicate() {{
            fn require<T: {bound}>() {{}}
            require::<verification::KeySlot<'static>>();
        }}"
        );
        compile(&probe, Some("E0277"))?;
    }
    Ok(())
}

#[test]
fn unrelated_failures_do_not_count() {
    let error = br#"{"level":"error","code":{"code":"E0499"}}"#;
    assert!(diagnostics(Some(1), error, Some("E0499")).is_ok());
    assert!(diagnostics(Some(1), error, Some("E0506")).is_err());
    assert!(diagnostics(Some(1), b"", Some("E0499")).is_err());
    assert!(diagnostics(Some(0), b"", Some("E0499")).is_err());
    assert!(diagnostics(Some(1), error, None).is_err());
    assert!(diagnostics(None, error, Some("E0499")).is_err());
    assert!(diagnostics(Some(1), b"invalid json", Some("E0499")).is_err());
}

#[test]
fn recipient_borrow_is_exclusive() -> Result<()> {
    let check = |actions: &str, expected| {
        let probe = format!(
            r#"
            use poly::mlkem::{{preflight::KeyInput, recipient::{{Error, Route, Slot}}}};
            fn consume(slot: &mut Slot<'_>, route: Route<'_>, raw: &mut [u8; 1184])
                -> Result<(), Error>
            {{
                let checked = slot.preflight(119, route, KeyInput::Raw(raw), 1088, 32)?;
                let key = checked.key();
                let plan: &requests::Plan = checked.plan();
                {actions}
                Ok(())
            }}
            "#
        );
        compile(&probe, expected)
    };
    let read = "let _hash: &[u8; 32] = key.hash();";
    let count = "let _report = plan.check(192, |_, size| Some(size));";
    let write = "raw[0] = 0;";
    let revoke = "slot.revoke(route, 7)?;";
    check(&format!("{read} {count} {write} {revoke}"), None)?;
    check(&format!("{count} {revoke} {read}"), Some("E0499"))?;
    check(&format!("{read} {revoke} {count}"), Some("E0499"))?;
    check(&format!("{count} {write} {read}"), Some("E0506"))
}

#[test]
fn recipient_slot_cannot_be_duplicated() -> Result<()> {
    for bound in ["Copy", "Clone"] {
        let probe = format!(
            "fn duplicate() {{
                fn require<T: {bound}>() {{}}
                require::<poly::mlkem::recipient::Slot<'static>>();
            }}"
        );
        compile(&probe, Some("E0277"))?;
    }
    Ok(())
}

#[test]
fn expanded_rows_hold_registration_and_cache() -> Result<()> {
    let check = |actions: &str, expected| {
        let probe = format!(
            r#"
            use poly::mlkem::{{preflight::KeyInput, recipient::{{Route, Slot}}, exchange::public::{{Resources, PublicRow}}}};
            use requests::readiness::{{Generation, Source}};
            fn use_rows(slot: &mut Slot<'_>, route: Route<'_>, raw: &mut [u8; 1184],
                        rows: &mut [PublicRow; 12], source: &mut Source) -> Option<u16> {{
                let checked = slot.preflight(12, route, KeyInput::Raw(raw), 1088, 32).ok()?;
                let cache = Resources {{ workspace_bytes: 25368, workspace_alignment: 8, rows }};
                let generation = Generation {{ provider: 9, process: 4 }};
                let view = checked.prepare_public(cache, generation, Some(source), |_, n| Some(n)).ok()?;
                let cell = view.transposed(1, 2)?;
                {actions}
                Some(coefficient)
            }}
        "#
        );
        compile(&probe, expected)
    };
    let read = "let coefficient = cell[0];";
    let revoke = "slot.revoke(route, 1).ok()?;";
    let replace = "rows[0] = PublicRow::EMPTY;";
    let change = "raw[0] = 0;";
    check(&format!("{read} {revoke} {replace} {change}"), None)?;
    check(&format!("{revoke} {read}"), Some("E0499"))?;
    check(&format!("{replace} {read}"), Some("E0506"))?;
    check(&format!("{change} {read}"), Some("E0506"))
}

#[test]
fn source_cannot_be_duplicated() -> Result<()> {
    for bound in ["Copy", "Clone"] {
        let probe = format!(
            "fn duplicate() {{
                fn require<T: {bound}>() {{}}
                require::<requests::readiness::Source>();
            }}"
        );
        compile(&probe, Some("E0277"))?;
    }
    Ok(())
}

#[test]
fn document_stages_and_borrows() -> Result<()> {
    let check = |steps: &str, expected| {
        compile(
            &format!(
                r#"
            fn consume(slot: &mut verification::KeySlot<'_>, sig: &mut [u8], chunk: &mut [u8;4])
                -> Result<(), verification::Error>
            {{
                let mut input = slot.begin_document(10, b"QGX/FILE/v1", sig, 4, 4)?;
                input.update(chunk)?;
                chunk[0] = 0;
                {steps}
                Ok(())
            }}
        "#
            ),
            expected,
        )
    };
    let finish = "let pending = input.finish()?;";
    let accept = "let accepted = pending.accept(slot, 12)?;";
    let read = "let _ = (accepted.digest(), accepted.length(), accepted.generation());";
    let suspend = "slot.change(4, verification::Action::Suspend)?;";
    let resume = "slot.change(4, verification::Action::Resume)?;";
    let revoke = "slot.change(4, verification::Action::Revoke)?;";
    check(
        &format!("{suspend} {finish} sig.fill(0); {resume} {accept} {read} {revoke}"),
        None,
    )?;
    check(&format!("sig.fill(0); {finish}"), Some("E0502"))?;
    check(&format!("{finish} input.update(chunk)?;"), Some("E0382"))?;
    check(&format!("{finish} let _ = pending.digest;"), Some("E0616"))?;
    let forge = "let _ = verification::document::Pending { digest: [0; 32], ..pending };";
    check(&format!("{finish} {forge}"), Some("E0451"))?;
    check(&format!("{finish} {accept} {accept} {read}"), Some("E0382"))?;
    check(&format!("{finish} {accept} {revoke} {read}"), Some("E0499"))
}

#[test]
fn incremental_states_are_unique() -> Result<()> {
    for state in [
        "sha3::Sha3_224",
        "sha3::Sha3_256",
        "sha3::Sha3_384",
        "sha3::Sha3_512",
        "poly::mldsa::verify::Verification<'static>",
        "slh::verify::Verification<'static>",
        "verification::document::Document<'static, 'static>",
        "verification::document::Pending<'static>",
        "verification::document::Accepted<'static, 'static>",
        "verification::document::readback::Readback<'static>",
        "verification::document::readback::Confirmed<'static>",
    ] {
        compile(&format!("fn take(_: {state}) {{}}"), None)?;
        for bound in ["Copy", "Clone"] {
            let probe = format!(
                "fn duplicate() {{
                fn require<T: {bound}>() {{}}
                require::<{state}>();
            }}"
            );
            compile(&probe, Some("E0277"))?;
        }
    }
    for (state, finish) in [
        ("sha3::Sha3_256", "finalize"),
        ("poly::mldsa::verify::Verification<'static>", "finish"),
        ("slh::verify::Verification<'static>", "finish"),
    ] {
        let once = format!("let _ = value.{finish}();");
        compile(&format!("fn consume(value: {state}) {{ {once} }}"), None)?;
        compile(
            &format!("fn consume(value: {state}) {{ {once} {once} }}"),
            Some("E0382"),
        )?;
    }
    Ok(())
}

#[test]
fn readback_stages_and_borrows() -> Result<()> {
    let check = |steps: &str, expected| {
        compile(
            &format!(
                r#"
            fn consume(slot: &mut verification::KeySlot<'_>,
                pending: verification::document::Pending<'_>, buf: &mut [u8])
                -> Result<(), verification::Error>
            {{
                let mut copy = pending.readback();
                copy.update(buf)?;
                buf.fill(0);
                {steps}
                Ok(())
            }}
        "#
            ),
            expected,
        )
    };
    let finish = "let confirmed = copy.finish()?;";
    let accept = "let accepted = confirmed.accept(slot, 14)?;";
    let read = "let _ = (accepted.digest(), accepted.length(), accepted.generation());";
    let revoke = "slot.change(4, verification::Action::Revoke)?;";
    check(
        &format!("slot.observe(12)?; {finish} {accept} {read} {revoke}"),
        None,
    )?;
    check(&format!("{revoke} {finish} {accept} {read}"), None)?;
    check("let _ = pending.accept(slot, 11)?;", Some("E0382"))?;
    check("let _ = copy.pending;", Some("E0616"))?;
    check("let _ = copy.accept(slot, 14)?;", Some("E0599"))?;
    check(&format!("{finish} copy.update(buf)?;"), Some("E0382"))?;
    check(&format!("{finish} let _ = confirmed.0;"), Some("E0616"))?;
    check(&format!("{finish} {accept} {accept} {read}"), Some("E0382"))?;
    check(&format!("{finish} {accept} {revoke} {read}"), Some("E0499"))
}

#[test]
fn registry_borrows() -> Result<()> {
    let check = |actions: &str, expected| {
        compile(
            &format!(
                r#"
            use verification::registry::{{Verifier,Replacement}};
            fn consume<'a>(verifier: &mut Verifier<'a>, body: &mut [u8; 114], signature: &[u8],
                next: Replacement<'a>) -> Result<usize, verification::Error>
            {{
                let result = verifier.verify(12, b"QGX/TX/v1", body, signature)?;
                {actions}
                Ok(length)
            }}"#
            ),
            expected,
        )
    };
    let read = "let length = result.message().len();";
    let write = "body[0] = 0;";
    let rotate = "verifier.rotate(13, 3, 7, 9, next)?;";
    check(&format!("{read} {write} {rotate}"), None)?;
    check(&format!("{rotate} {read}"), Some("E0499"))?;
    check(&format!("{write} {read}"), Some("E0506"))?;
    check(&format!("{read} let _ = verifier.slot;"), Some("E0616"))?;
    check(&format!("{read} let _ = verifier.retired;"), Some("E0616"))
}

#[test]
fn registry_states_are_unique() -> Result<()> {
    for name in [
        "Verifier<'static>",
        "receipt::Recorded<'static>",
        "receipt::Historical<'static>",
        "archive::Plan<'static>",
        "archive::Batch<'static>",
        "document::Document<'static, 'static>",
        "document::Readback<'static>",
        "document::Confirmed<'static>",
    ] {
        let ty = format!("verification::registry::{name}");
        compile(&format!("fn accept(_: {ty}) {{}}"), None)?;
        for bound in ["Copy", "Clone"] {
            let probe = format!("fn check() {{ fn require<T:{bound}>() {{}} require::<{ty}>(); }}");
            compile(&probe, Some("E0277"))?;
        }
    }
    Ok(())
}

#[test]
fn registry_document_stages() -> Result<()> {
    let check = |actions: &str, expected| {
        compile(
            &format!(
                r#"
            fn receive(signer: &mut verification::registry::Verifier<'_>,
                mut doc: verification::registry::document::Document<'_, '_>,
                bytes: &mut [u8]) -> Result<(),verification::Error>
            {{
                doc.update(bytes)?;
                let mut copy = doc.finish()?;
                copy.update(bytes)?;
                bytes.fill(0);
                {actions}
                Ok(())
            }}"#
            ),
            expected,
        )
    };
    let finish = "let confirmed = copy.finish()?;";
    let accept = "let receipt = confirmed.accept(signer, 33)?;";
    let read = "let _ = (receipt.digest(),receipt.length(),receipt.generation());";
    let revoke = "signer.change(33, 2, 3, 4, verification::Action::Revoke)?;";
    check(&format!("{finish} {accept} {read} {revoke}"), None)?;
    check(&format!("{revoke} {finish} {accept} {read}"), None)?;
    check("let _ = copy.accept(signer,33)?;", Some("E0599"))?;
    check("let _ = copy.inner;", Some("E0616"))?;
    check(&format!("{finish} let _ = confirmed.inner;"), Some("E0616"))?;
    check(&format!("{finish} {accept} {revoke} {read}"), Some("E0499"))?;
    check(&format!("{finish} {accept} {read} {accept}"), Some("E0382"))
}

#[test]
fn receipt_borrows_and_authority() -> Result<()> {
    let live = |action: &str, expected| {
        compile(
            &format!(
                r#"
                use verification::registry::{{Verifier,receipt}};
                fn record(signer: &mut Verifier<'_>, msg: &mut [u8; 114], sig: &mut [u8; 3309])
                    -> Result<(),receipt::Error>
                {{
                    let checked = signer.verify_recorded(14, b"QGX/TX/v1", msg, sig)?;
                    {action}
                    Ok(())
                }}"#
            ),
            expected,
        )
    };
    let read = "let _ = (checked.message(), checked.snapshot().as_bytes(), checked.seal());";
    let revoke = "let _ = signer.change(15,7,8,4,verification::Action::Revoke);";
    live(&format!("{read} {revoke} msg[0]=0; sig[0]=0;"), None)?;
    live(&format!("{revoke} {read}"), Some("E0499"))?;
    live(&format!("msg[0]=0; {read}"), Some("E0506"))?;
    live(&format!("sig[0]=0; {read}"), Some("E0506"))?;
    live(
        "let _ = receipt::Recorded {seal:[0;32], ..checked};",
        Some("E0451"),
    )?;

    let archived = |action: &str, expected| {
        compile(
            &format!(
                r#"
                use verification::registry::{{Registration,receipt}};
                fn inspect(config: Registration<'_>, snap: &[u8], anchor: &[u8;32],
                    msg: &[u8], sig: &[u8]) -> Result<(),receipt::Error>
                {{
                    let prior = receipt::recheck(config,snap,anchor,msg,sig)?;
                    {action}
                    Ok(())
                }}"#
            ),
            expected,
        )
    };
    archived("let _: &[u8] = prior.message();", None)?;
    archived("let _: receipt::Recorded<'_> = prior;", Some("E0308"))?;
    archived("let _: verification::Verified<'_> = prior;", Some("E0308"))?;
    archived("let _ = prior.snapshot();", Some("E0599"))?;
    archived("let _ = receipt::Historical(msg);", Some("E0603"))
}

#[test]
fn archive_ownership_and_delivery() -> Result<()> {
    let check = |action: &str, expected| {
        compile(
            &format!(
                r#"
                use verification::registry::archive::{{Plan,Entry,Batch,Error}};
                fn consume(entries: &mut [Entry<'_>], data: &mut [u8]) -> Result<(),Error> {{
                    let plan = Plan::new(entries, 3, 10618)?;
                    {action}
                    Ok(())
                }}"#
            ),
            expected,
        )
    };
    let verify = "let checked = plan.verify(data)?;";
    let read = "let _ = checked.messages();";
    let change = "entries[0].seal.fill(0);";
    check(&format!("{verify} {change} {read} data.fill(0);"), None)?;
    check(&format!("{change} {verify} {read}"), Some("E0502"))?;
    check(&format!("{verify} data.fill(0); {read}"), Some("E0502"))?;
    check("let _ = plan.messages();", Some("E0599"))?;
    check(&format!("{verify} {verify} {read}"), Some("E0382"))?;
    check(
        &format!("{verify} let _ = checked.messages;"),
        Some("E0616"),
    )?;
    check(
        &format!("{verify} let _ = Batch {{ count: 1, ..checked }};"),
        Some("E0451"),
    )?;
    check(
        &format!("{verify} let _: verification::Verified<'_> = checked;"),
        Some("E0308"),
    )
}

#[test]
fn attached_workspace_and_authority() -> Result<()> {
    let check = |steps: &str, expected| {
        compile(
            &format!(
                r#"
                use verification::registry::{{Verifier, Replacement, attached, receipt}};
                fn receive<'a>(signer: &mut Verifier<'a>, work: &mut [u8], part: &mut [u8],
                    next: Option<Replacement<'a>>) -> Result<(), attached::Error>
                {{
                    let mut input = signer.begin_attached(10, b"QGX/TX/v1", 114, work)?;
                    input.update(part)?;
                    part.fill(0);
                    if let Some(key) = next {{
                        signer.rotate(11, 7, 8, 4, key).map_err(attached::Error::Verification)?;
                    }}
                    {steps}
                    Ok(())
                }}"#
            ),
            expected,
        )
    };
    let remaining = "let _ = input.remaining()?;";
    let finish = "let checked: receipt::Recorded<'_> = input.finish(signer, 14)?;";
    let borrow = "let signature: &[u8] = checked.signature();";
    let read = "let _ = signature.len();";
    let write = "work.fill(0);";
    let revoke = "let _ = signer.change(15, 7, 8, 4, verification::Action::Revoke);";
    // Input fragments and the registration can change while the workspace
    // is on loan. Only the returned signature is still in use at the end.
    check(
        &format!("{remaining} {finish} {borrow} {read} {write} {revoke}"),
        None,
    )?;
    check(&format!("{write} {remaining}"), Some("E0499"))?;
    check("let _ = input.message();", Some("E0599"))?;
    check("let _ = input.workspace;", Some("E0616"))?;
    check("let _ = input.clone();", Some("E0599"))?;
    check(&format!("{finish} {remaining}"), Some("E0382"))?;
    check(&format!("{finish} {borrow} {write} {read}"), Some("E0499"))?;
    check(&format!("{finish} {borrow} {revoke} {read}"), Some("E0499"))?;
    let forge = "let _ = receipt::Recorded { signature: &[], ..checked };";
    check(&format!("{finish} {forge}"), Some("E0451"))
}

#[test]
fn coalesced_input_borrows_only_suffix_source() -> Result<()> {
    let check = |steps: &str, expected| {
        compile(
            &format!(
                r#"
                use verification::registry::attached::{{Attached, Error as FeedError, Progress}};
                fn consume(mut session: Attached<'_, '_>, bytes: &mut [u8]) -> Result<(), FeedError> {{
                    let Progress::Complete(rest) = session.feed(bytes)? else {{ return Ok(()) }};
                    {steps}
                    Ok(())
                }}"#
            ),
            expected,
        )
    };
    let end = "drop(session);";
    let read = "let _ = rest.len();";
    let write = "bytes.fill(0);";
    check(&format!("{end} {read} {write}"), None)?;
    check(&format!("{end} {write} {read}"), Some("E0502"))?;
    check(
        "let next = { let short = [0; 8]; session.feed(&short)? }; let _ = matches!(next, Progress::Pending(_));",
        Some("E0597"),
    )
}
