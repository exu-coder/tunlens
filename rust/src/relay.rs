//! Shared bidirectional byte-forwarding loop.
//!
//! Both capture points — the SOCKS5 listener and the root-mode transparent
//! listener — hand an already-connected pair of TCP streams to [`relay`]. The
//! loop copies bytes unchanged in both directions, feeding each chunk to the
//! flow dissector before forwarding it. There is no write path for modifying a
//! payload.

use crate::events::Direction;
use crate::flow::{Flow, FlowKey};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const CHUNK: usize = 16 * 1024;

/// Copy bytes from `from` to `to` in one direction, observing each chunk.
pub fn pump(
    mut from: TcpStream,
    mut to: TcpStream,
    direction: Direction,
    flow: Arc<Mutex<Flow>>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut buf = vec![0u8; CHUNK];
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        flow.lock().unwrap().on_chunk(direction, &buf[..n]);
        if let Err(err) = to.write_all(&buf[..n]) {
            return Err(err);
        }
    }
    let _ = to.shutdown(Shutdown::Write);
    Ok(())
}

/// Relay an accepted `app` stream to `upstream` until both sides close.
///
/// `client` is the app-side peer address and `remote` the real destination;
/// together they label the flow in emitted events.
pub fn relay(
    app: TcpStream,
    upstream: TcpStream,
    client: SocketAddr,
    remote: SocketAddr,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let key = FlowKey::new(client, remote);
    let flow = Arc::new(Mutex::new(Flow::new(key)));

    let app_read = app.try_clone()?;
    let upstream_read = upstream.try_clone()?;
    let flow_client = flow.clone();
    let shutdown_client = shutdown.clone();

    let client_to_remote =
        thread::spawn(move || pump(app_read, upstream, Direction::Client, flow_client, shutdown_client));
    let remote_to_client =
        thread::spawn(move || pump(upstream_read, app, Direction::Server, flow, shutdown));

    let _ = client_to_remote.join();
    let _ = remote_to_client.join();
    Ok(())
}
