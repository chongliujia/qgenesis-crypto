//! P84.4. Connect two copies of the current executable without concurrent
//! Cargo launches. Hold the receiver's report until both workers have exited.

use super::LONG;
use crate::{Result, scratch::Scratch};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Worker(Child);

impl Worker {
    fn done(&mut self, role: &str) -> Result<bool> {
        match self.0.try_wait()? {
            None => Ok(false),
            Some(status) if status.success() => Ok(true),
            Some(status) => Err(format!("document {role} exited with {status}").into()),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn monitor(sender: &mut Worker, receiver: &mut Worker, deadline: Instant) -> Result<()> {
    loop {
        let sent = sender.done("send")?;
        let received = receiver.done("receive")?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "document pipe timed out").into());
        }
        if sent && received {
            return Ok(());
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn publish(report: impl Read, mut output: impl Write) -> Result<()> {
    let mut received = Vec::new();
    report.take(89).read_to_end(&mut received)?;
    if received != format!("bytes=1048583 sha3-256={LONG}\n").as_bytes() {
        return Err("unexpected document receipt".into());
    }
    output.write_all(&received)?;
    output.flush()?;
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    let binary = env::current_exe()?;
    let dir = Scratch::new()?;
    let report = dir.path().join("receipt");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut receiver = Worker(
        Command::new(&binary)
            .args(["document", "receive"])
            .stdin(Stdio::piped())
            .stdout(File::create_new(&report)?)
            .spawn()?,
    );
    // Transfer the only write handle to the sender. Any retained copy here
    // would keep the receiver's final EOF probe waiting indefinitely.
    let writer = receiver.0.stdin.take().ok_or("missing document pipe")?;
    let mut sender = Worker(
        Command::new(binary)
            .args(["document", "send"])
            .stdin(Stdio::null())
            .stdout(writer)
            .spawn()?,
    );
    monitor(&mut sender, &mut receiver, deadline)?;
    publish(File::open(report)?, io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_report_or_silence() -> Result<()> {
        let line = b"bytes=1048583 sha3-256=d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6\n";
        let mut output = Vec::new();
        let mut corrupted = *line;
        *corrupted.first_mut().ok_or("empty report")? = b'B';
        for end in 0..line.len() {
            assert!(publish(line.split_at(end).0, &mut output).is_err());
        }
        assert!(publish(corrupted.as_slice(), &mut output).is_err());
        let mut extra = io::repeat(0).take(4096);
        assert!(publish(line.as_slice().chain(&mut extra), &mut output).is_err());
        assert_eq!(extra.limit(), 4095);
        assert!(output.is_empty());
        publish(line.as_slice(), &mut output)?;
        assert_eq!(output, line);
        Ok(())
    }

    fn worker(valid: bool) -> Result<Worker> {
        // A list operation exits zero without running the suite recursively.
        let flag = if valid {
            "--list"
        } else {
            "--invalid-test-option"
        };
        Ok(Worker(
            Command::new(env::current_exe()?)
                .arg(flag)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        ))
    }

    #[test]
    fn both_exit_codes_and_deadline() -> Result<()> {
        for (send, receive) in [(true, true), (false, true), (true, false)] {
            let mut first = worker(send)?;
            let mut second = worker(receive)?;
            let result = monitor(
                &mut first,
                &mut second,
                Instant::now() + Duration::from_secs(15),
            );
            if send && receive {
                result?;
            } else {
                let error = result.err().ok_or("accepted failed command")?.to_string();
                let role = if send { "receive" } else { "send" };
                assert!(error.starts_with(&format!("document {role} exited with")));
            }
        }
        let error = monitor(&mut worker(true)?, &mut worker(true)?, Instant::now())
            .err()
            .ok_or("accepted expired deadline")?;
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
