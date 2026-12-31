//! H108. Expected transitions use the fixed H106 plan, never the worker's view.

use super::{
    Batch::{A, B},
    Corpus, ORDER, PENDING,
    Reply::{Applied, AtA, AtB, Corrupt, Empty, Rejected, Retry},
    SELECTED, Site,
    Stage::{BeforeCommit, Committed, Contended, Data},
    fs, io,
    std::vec::Vec,
    stream, unexpected,
};

fn batches() -> io::Result<Vec<u8>> {
    stream(&Corpus::load().map_err(unexpected)?, &ORDER).map_err(unexpected)
}

#[test]
fn crash_and_retry() -> io::Result<()> {
    let bytes = batches()?;
    let (a, b) = bytes.split_at(6854);
    for (op, input, previous, current) in [(A, a, Empty, AtA), (B, b, AtA, AtB)] {
        for cut in [Data, BeforeCommit, Committed] {
            let site = Site::new()?;
            if op == B {
                assert_eq!(site.run(Some(A), a)?, Applied);
            }
            site.park(Some(op), input, cut)?.kill()?;
            let visible = cut == Committed;
            assert_eq!(
                site.run(None, &[])?,
                if visible { current } else { previous }
            );
            assert_eq!(site.dir().join(PENDING).try_exists()?, cut == BeforeCommit);
            let resumed = site.run(Some(op), input)?;
            assert_eq!(resumed, if visible { Retry } else { Applied });
            assert_eq!(site.run(None, &[])?, current);
            assert_eq!(site.run(Some(op), input)?, Retry);
            assert!(!site.dir().join(PENDING).try_exists()?);
            let path = if op == A { "batch-a" } else { "batch-b" };
            let journal = fs::read(site.dir().join(path))?;
            let prefix = if op == A { a } else { &bytes };
            assert_eq!(journal.get(101..), Some(prefix));
        }
    }
    Ok(())
}

#[test]
fn rejected_batches_preserve_history() -> io::Result<()> {
    let bytes = batches()?;
    let (a, b) = bytes.split_at(6854);
    let site = Site::new()?;
    assert_eq!(site.run(Some(B), b)?, Rejected("batch order"));
    assert_eq!(site.run(None, &[])?, Empty);
    assert_eq!(site.run(Some(A), a)?, Applied);
    let head = site.dir().join(SELECTED);
    let base = fs::read(&head)?;
    let corpus = Corpus::load().map_err(unexpected)?;
    let mut longer = b.to_vec();
    longer.push(0);
    let mut bad = b.to_vec();
    *bad.last_mut().ok_or_else(|| unexpected("signature"))? ^= 1;
    let mut header = b.to_vec();
    *header.get_mut(6857).ok_or_else(|| unexpected("header"))? ^= 1;
    for (part, error) in [
        (b.split_at(10280).0, "length"),
        (&longer, "length"),
        (&header, "frame"),
        (&bad, "signature"),
        (&stream(&corpus, &[0, 2, 3]).map_err(unexpected)?, "account"),
        (
            &stream(&corpus, &[0, 2, 0]).map_err(unexpected)?,
            "sequence",
        ),
    ] {
        assert_eq!(site.run(Some(B), part)?, Rejected(error));
        assert_eq!(fs::read(&head)?, base);
        assert!(!site.dir().join("batch-b").try_exists()?);
        assert!(!site.dir().join(PENDING).try_exists()?);
    }
    assert_eq!(site.run(None, &[])?, AtA);
    assert_eq!(site.run(Some(B), b)?, Applied);
    let committed = fs::read(&head)?;
    assert_eq!(site.run(Some(A), a)?, Rejected("batch order"));
    assert_eq!(site.run(Some(B), &bad)?, Rejected("signature"));
    assert_eq!(site.run(Some(B), b)?, Retry);
    assert_eq!(fs::read(head)?, committed);
    assert_eq!(site.run(None, &[])?, AtB);
    Ok(())
}

#[test]
fn corruption_no_fallback() -> io::Result<()> {
    let bytes = batches()?;
    let (a, b) = bytes.split_at(6854);
    let site = Site::new()?;
    let dir = site.dir();
    assert_eq!(site.run(Some(A), a)?, Applied);
    let base = fs::read(dir.join(SELECTED))?;
    let prior = fs::read(dir.join("batch-a"))?;
    for target in ["batch-b", PENDING, "batch-a", SELECTED] {
        let writer = site.park(Some(B), b, BeforeCommit)?;
        fs::write(dir.join(target), b"broken")?;
        assert_eq!(writer.resume()?, Corrupt);
        if target == SELECTED {
            assert_eq!(site.run(None, &[])?, Corrupt);
            fs::write(dir.join(SELECTED), &base)?;
        }
        if target == "batch-a" {
            assert_eq!(site.run(None, &[])?, Corrupt);
            fs::write(dir.join("batch-a"), &prior)?;
        }
        assert_eq!(fs::read(dir.join(SELECTED))?, base);
        assert_eq!(site.run(None, &[])?, AtA);
    }

    reject_damaged_commit(&site, a, b, &base, &prior)
}

fn reject_damaged_commit(
    site: &Site,
    a: &[u8],
    b: &[u8],
    base: &[u8],
    prior: &[u8],
) -> io::Result<()> {
    let dir = site.dir();
    // A complete earlier version and an apparently usable pending file
    // must never rescue a missing or corrupted committed B.
    let writer = site.park(Some(B), b, Committed)?;
    let data = dir.join("batch-b");
    let good = fs::read(&data)?;
    let mut changed = good.clone();
    *changed.last_mut().ok_or_else(|| unexpected("journal"))? ^= 1;
    fs::write(&data, &changed)?;
    assert_eq!(writer.resume()?, Corrupt);
    fs::write(dir.join(PENDING), base)?;
    let head = dir.join(SELECTED);
    let selected = fs::read(&head)?;
    assert_ne!(selected, base);
    let mut extra = good.clone();
    extra.push(0);
    for corrupt in [&changed[..], prior, &extra] {
        fs::write(&data, corrupt)?;
        assert_eq!(site.run(Some(B), b)?, Corrupt);
        assert_eq!(fs::read(&data)?, corrupt);
    }
    fs::remove_file(&data)?;
    assert_eq!(site.run(None, &[])?, Corrupt);
    fs::write(&data, &good)?;
    assert_eq!(site.run(None, &[])?, AtB);
    fs::remove_file(&head)?;
    assert_eq!(site.run(Some(A), a)?, Corrupt);
    let mut wrong = selected.clone();
    *wrong.last_mut().ok_or_else(|| unexpected("selector"))? ^= 1;
    fs::write(&head, wrong)?;
    assert_eq!(site.run(None, &[])?, Corrupt);
    assert_eq!(fs::read(dir.join(PENDING))?, base);
    fs::write(head, selected)?;
    assert_eq!(site.run(Some(B), b)?, Retry);
    Ok(())
}

#[test]
fn contenders_reload() -> io::Result<()> {
    let bytes = batches()?;
    let (a, b) = bytes.split_at(6854);
    for cut in [BeforeCommit, Committed] {
        let site = Site::new()?;
        let holder = site.park(Some(A), a, cut)?;
        let mut waiter = site.park(Some(A), a, Contended)?;
        waiter.release()?;
        holder.kill()?;
        let expected = if cut == BeforeCommit { Applied } else { Retry };
        assert_eq!(waiter.finish()?, expected);
        assert_eq!(site.run(None, &[])?, AtA);
        let holder = site.park(Some(B), b, cut)?;
        let mut waiter = site.park(Some(A), a, Contended)?;
        waiter.release()?;
        assert_eq!(holder.resume()?, Applied);
        assert_eq!(waiter.finish()?, Rejected("batch order"));
        assert_eq!(site.run(None, &[])?, AtB);
    }
    let site = Site::new()?;
    let holder = site.park(Some(A), a, BeforeCommit)?;
    let mut waiter = site.park(Some(B), b, Contended)?;
    waiter.release()?;
    assert_eq!(holder.resume()?, Applied);
    assert_eq!(waiter.finish()?, Applied);
    assert_eq!(site.run(None, &[])?, AtB);
    Ok(())
}
