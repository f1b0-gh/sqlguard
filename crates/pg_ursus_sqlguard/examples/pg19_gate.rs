//! Qualification reader that holds a completed native reply during grant revocation.
mod support;

use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use support::{prefix, read_body, wait_for_owner};

fn number(path: &Path) -> io::Result<Option<u64>> {
    let value = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    value
        .trim()
        .parse()
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn write_number(path: &Path, value: u64) -> io::Result<()> {
    let pending = path.with_extension("next");
    fs::write(&pending, value.to_string())?;
    fs::rename(pending, path)
}

fn completed(barrier: &Path) -> io::Result<()> {
    let counter = barrier.join("hydrations");
    let count = number(&counter)?
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| io::Error::other("hydration count overflow"))?;
    write_number(&counter, count)?;
    let arm = barrier.join("arm");
    match number(&arm)? {
        None => Ok(()),
        Some(2) => write_number(&arm, 1),
        Some(1) => wait_for_owner(barrier, Duration::from_secs(4)),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid barrier count",
        )),
    }
}

fn relay(barrier: &Path, mut native_in: impl Write, mut native_out: impl Read) -> io::Result<()> {
    let mut requests = io::stdin().lock();
    let mut replies = io::stdout().lock();
    while let Some(header) = prefix::<4>(&mut requests)? {
        let request = read_body(&mut requests, u32::from_be_bytes(header), 256 * 1024)?;
        native_in.write_all(&header)?;
        native_in.write_all(&request)?;
        native_in.flush()?;
        let mut reply = [0; 5];
        native_out.read_exact(&mut reply)?;
        let [status, a, b, c, d] = reply;
        let body = read_body(
            &mut native_out,
            u32::from_be_bytes([a, b, c, d]),
            320 * 1024,
        )?;
        if status == 0 {
            completed(barrier)?;
        }
        replies.write_all(&reply)?;
        replies.write_all(&body)?;
        replies.flush()?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args_os().skip(1).ne(["serve-page", "--cache"]) {
        return Err("expected serve-page --cache".into());
    }
    let root = env::var_os("PG_URSUS_FIXTURE_ROOT").ok_or("missing PG_URSUS_FIXTURE_ROOT")?;
    let reader = env::var_os("URSUS_NATIVE_READER").ok_or("missing URSUS_NATIVE_READER")?;
    let mut child = Command::new(reader)
        .args(["serve-page", "--cache"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = match (child.stdin.take(), child.stdout.take()) {
        (Some(input), Some(output)) => relay(&Path::new(&root).join("barrier"), input, output),
        _ => Err(io::Error::other("native reader pipes unavailable")),
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(format!("native reader exited with {status}").into());
    }
    Ok(())
}
