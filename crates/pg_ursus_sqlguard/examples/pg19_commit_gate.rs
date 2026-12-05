//! Holds a PostgreSQL COMMIT acknowledgement while the managed policy owner rotates authority.
//! Run on a private Unix socket with PostgreSQL SSL negotiation disabled.
mod support;

use std::{
    env, fs,
    io::{self, Write},
    net::Shutdown,
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    thread,
    time::Duration,
};
use support::{prefix, read_body, wait_for_owner};

fn responses(server: &mut UnixStream, client: &mut UnixStream, barrier: &Path) -> io::Result<()> {
    while let Some(header) = prefix::<5>(server)? {
        let [kind, a, b, c, d] = header;
        let length = u32::from_be_bytes([a, b, c, d])
            .checked_sub(4)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PostgreSQL message length",
                )
            })?;
        let body = read_body(server, length, 16 * 1024 * 1024 - 4)?;
        if kind == b'C' && body == b"COMMIT\0" && barrier.join("arm").try_exists()? {
            wait_for_owner(barrier, Duration::from_secs(35))?;
            eprintln!("released native COMMIT acknowledgement after managed activation changed");
        }
        client.write_all(&header)?;
        client.write_all(&body)?;
    }
    Ok(())
}

fn serve(listener: &UnixListener, backend: &Path, barrier: &Path) -> io::Result<()> {
    let (mut client, _) = listener.accept()?;
    let mut server = UnixStream::connect(backend)?;
    let mut incoming = client.try_clone()?;
    let mut outgoing = server.try_clone()?;
    thread::scope(|scope| {
        let upstream = scope.spawn(move || {
            let copied = io::copy(&mut incoming, &mut outgoing);
            let _ = outgoing.shutdown(Shutdown::Write);
            copied
        });
        let result = responses(&mut server, &mut client, barrier);
        let _ = client.shutdown(Shutdown::Both);
        let _ = server.shutdown(Shutdown::Both);
        let upstream = upstream
            .join()
            .map_err(|_| io::Error::other("PostgreSQL request forwarder terminated"))?;
        result?;
        upstream.map(|_| ())
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let backend = args.next().ok_or("expected backend socket")?;
    let socket = args.next().ok_or("expected private listener socket")?;
    let barrier = args.next().ok_or("expected barrier directory")?;
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    let listener = UnixListener::bind(&socket)?;
    let result = serve(&listener, Path::new(&backend), Path::new(&barrier));
    drop(listener);
    let removed = fs::remove_file(socket);
    result?;
    removed?;
    Ok(())
}
