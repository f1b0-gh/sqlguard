//! Framed reads and the owner-controlled barrier shared by the live PG19 tests.
use std::{
    fs,
    io::{self, Read},
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(crate) fn prefix<const N: usize>(source: &mut impl Read) -> io::Result<Option<[u8; N]>> {
    let mut buffer = [0; N];
    // EOF between messages is an orderly shutdown. EOF inside a message is an error.
    match source.read_exact(&mut buffer[..1]) {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    source.read_exact(&mut buffer[1..])?;
    Ok(Some(buffer))
}

pub(crate) fn read_body(source: &mut impl Read, length: u32, maximum: u32) -> io::Result<Vec<u8>> {
    if length > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized protocol frame",
        ));
    }
    let mut body = vec![0; length as usize];
    source.read_exact(&mut body)?;
    Ok(body)
}

pub(crate) fn wait_for_owner(barrier: &Path, timeout: Duration) -> io::Result<()> {
    fs::write(barrier.join("arrived"), [])?;
    let started = Instant::now();
    while !barrier.join("allow").try_exists()? {
        if started.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner did not release the test barrier",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
    fs::remove_file(barrier.join("arm"))
}
