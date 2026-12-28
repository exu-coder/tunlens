//! Root-mode transparent TCP listener (and optional UDP:53 listener).
//!
//! `iptables -t nat ... -j REDIRECT --to-ports 1081` rewrites the destination
//! of selected apps' TCP connections to this listener after the kernel has
//! already completed the handshake. For each accepted socket we recover the
//! real destination with `getsockopt(SOL_IP, SO_ORIGINAL_DST)`, dial it
//! directly, and hand the pair to [`crate::relay`] for unchanged forwarding and
//! dissection.
//!
//! UDP DNS is optional: with `IP_RECVORIGDSTADDR`, `recvmsg` reports the
//! original destination in a control message; the query is relayed upstream
//! and the answer is sent back from the same socket.

use crate::dissect;
use crate::events::{emit, hex_preview, now_ms, AppProtocol, Direction, FlowEvent};
use crate::relay;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Linux `SO_ORIGINAL_DST` (level `SOL_IP`).
pub const SO_ORIGINAL_DST: i32 = 80;
/// Linux `IP_RECVORIGDSTADDR` socket option.
const IP_RECVORIGDSTADDR: i32 = 20;
/// Linux `IP_ORIGDSTADDR` control-message type.
const IP_ORIGDSTADDR: i32 = 20;

const DIAL_TIMEOUT: Duration = Duration::from_secs(8);

static CONNECTIONS: AtomicU64 = AtomicU64::new(0);

pub fn connection_count() -> u64 {
    CONNECTIONS.load(Ordering::Relaxed)
}

/// Bind `listen` and serve transparent TCP until `shutdown` is set.
pub fn serve(listen: SocketAddr, shutdown: Arc<AtomicBool>) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    serve_listener(listener, shutdown)
}

/// Serve on an already-bound listener (lets callers fail fast on a port clash).
pub fn serve_listener(listener: TcpListener, shutdown: Arc<AtomicBool>) -> io::Result<()> {
    serve_with(listener, shutdown, |stream, _peer| original_dst(stream))
}

/// Spawn the listener on a background thread; returns its join handle.
pub fn spawn(listener: TcpListener, shutdown: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        if let Err(err) = serve_listener(listener, shutdown) {
            eprintln!("[transparent] serve failed: {err}");
        }
    })
}

fn serve_with<F>(listener: TcpListener, shutdown: Arc<AtomicBool>, resolve: F) -> io::Result<()>
where
    F: Fn(&TcpStream, SocketAddr) -> io::Result<SocketAddr> + Send + Sync + 'static,
{
    listener.set_nonblocking(true)?;
    let resolve = Arc::new(resolve);

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                let shutdown = shutdown.clone();
                let resolve = resolve.clone();
                thread::spawn(move || {
                    if let Err(err) = handle(stream, peer, &*resolve, shutdown) {
                        if err.kind() != io::ErrorKind::UnexpectedEof {
                            eprintln!("[transparent] {peer} closed: {err}");
                        }
                    }
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn handle<F>(
    stream: TcpStream,
    peer: SocketAddr,
    resolve: &F,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()>
where
    F: Fn(&TcpStream, SocketAddr) -> io::Result<SocketAddr>,
{
    stream.set_nodelay(true)?;
    let target = match resolve(&stream, peer) {
        Ok(target) => target,
        Err(err) => {
            eprintln!("[transparent] {peer}: cannot recover original destination: {err}");
            return Err(err);
        }
    };

    let upstream = match TcpStream::connect_timeout(&target, DIAL_TIMEOUT) {
        Ok(upstream) => upstream,
        Err(err) => {
            eprintln!("[transparent] {peer} -> {target}: dial failed: {err}");
            return Err(err);
        }
    };
    upstream.set_nodelay(true)?;
    eprintln!("[transparent] {peer} -> {target}");
    relay::relay(stream, upstream, peer, target, shutdown)
}

/// Recover the pre-REDIRECT IPv4 destination of an accepted socket.
pub fn original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ptr = &storage as *const libc::sockaddr_storage as *const u8;
    let limit = std::mem::size_of::<libc::sockaddr_storage>();
    let bytes = unsafe { std::slice::from_raw_parts(ptr, (len as usize).min(limit)) };
    parse_original_dst(bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_ORIGINAL_DST did not contain an IPv4 destination",
        )
    })
}

/// Decode a `sockaddr_in`-shaped byte buffer into an IPv4 socket address.
///
/// IPv6 and truncated buffers are rejected: IPv6 capture is deliberately out of
/// scope for v1.
pub fn parse_original_dst(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 16 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]) as i32;
    if family != libc::AF_INET {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Bind a UDP socket and relay DNS queries with `IP_ORIGDSTADDR` until
/// `shutdown` is set. Used by the optional `--dns-listen` / JNI path.
pub fn serve_dns(listen: SocketAddr, shutdown: Arc<AtomicBool>) -> io::Result<()> {
    let socket = UdpSocket::bind(listen)?;
    serve_dns_socket(socket, shutdown)
}

/// Serve DNS on an already-bound UDP socket.
pub fn serve_dns_socket(socket: UdpSocket, shutdown: Arc<AtomicBool>) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    enable_orig_dst(fd)?;
    socket.set_nonblocking(true)?;
    let responder = Arc::new(socket.try_clone()?);

    let mut buf = vec![0u8; 4096];
    let mut control = vec![0u8; 256];
    while !shutdown.load(Ordering::Relaxed) {
        match recv_orig_dst(fd, &mut buf, &mut control) {
            Ok(Some((len, client, original))) => {
                let query = buf[..len].to_vec();
                emit_dns_query(&query, original);
                let responder = responder.clone();
                thread::spawn(move || {
                    if let Some(answer) = forward_dns(&query, original) {
                        if let Err(err) = responder.send_to(&answer, client) {
                            eprintln!("[transparent:dns] reply to {client} failed: {err}");
                        }
                    }
                });
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn enable_orig_dst(fd: RawFd) -> io::Result<()> {
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            IP_RECVORIGDSTADDR,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive one datagram together with its source and original destination.
fn recv_orig_dst(
    fd: RawFd,
    buf: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut from as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
            return Ok(None);
        }
        return Err(err);
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        eprintln!("[transparent:dns] control message truncated; dropping datagram");
        return Ok(None);
    }
    let len = n as usize;

    let from_ptr = &from as *const libc::sockaddr_storage as *const u8;
    let from_bytes =
        unsafe { std::slice::from_raw_parts(from_ptr, (msg.msg_namelen as usize).min(128)) };
    let Some(client) = parse_original_dst(from_bytes) else {
        eprintln!("[transparent:dns] non-IPv4 or malformed sender address");
        return Ok(None);
    };

    let mut original: Option<SocketAddr> = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg as *const libc::msghdr) };
    while !cmsg.is_null() {
        let level = unsafe { (*cmsg).cmsg_level };
        let kind = unsafe { (*cmsg).cmsg_type };
        if level == libc::IPPROTO_IP && kind == IP_ORIGDSTADDR {
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            let header = unsafe { libc::CMSG_LEN(0) } as usize;
            let total = unsafe { (*cmsg).cmsg_len } as usize;
            if total >= header {
                let bytes = unsafe { std::slice::from_raw_parts(data, total - header) };
                original = parse_original_dst(bytes);
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg as *const libc::msghdr, cmsg) };
    }

    match original {
        Some(dst) => Ok(Some((len, client, dst))),
        None => {
            eprintln!("[transparent:dns] datagram had no IP_ORIGDSTADDR; dropping");
            Ok(None)
        }
    }
}

/// Report a DNS question so the overlay shows names, not just addresses.
fn emit_dns_query(query: &[u8], from: SocketAddr) {
    let Some(question) = dissect::dns_question(query) else {
        return;
    };
    emit(FlowEvent {
        ts_ms: now_ms(),
        host: question.name.clone(),
        port: 53,
        direction: Direction::Client,
        protocol: AppProtocol::Dns,
        op: "query".into(),
        summary: format!("DNS {} {}", question.name, question.qtype),
        detail: Some(serde_json::json!({
            "name": question.name,
            "qtype": question.qtype,
            "id": question.id,
        })),
        raw_hex: hex_preview(query, 128),
        bytes: query.len(),
        flow: format!("{from}>dns"),
    });
}

/// One blocking round trip per query, bounded by a timeout.
fn forward_dns(query: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    socket.send_to(query, upstream).ok()?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = socket.recv_from(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{set_sink, FlowEvent};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn sockaddr_bytes(family: u16, port: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![0u8; 16];
        bytes[0..2].copy_from_slice(&family.to_ne_bytes());
        bytes[2..4].copy_from_slice(&port.to_be_bytes());
        bytes[4..8].copy_from_slice(&ip);
        bytes
    }

    #[test]
    fn parses_original_dst_sockaddr_in() {
        let bytes = sockaddr_bytes(libc::AF_INET as u16, 443, [203, 0, 113, 10]);
        assert_eq!(
            parse_original_dst(&bytes),
            Some("203.0.113.10:443".parse().unwrap())
        );

        let loopback = sockaddr_bytes(libc::AF_INET as u16, 8080, [127, 0, 0, 1]);
        assert_eq!(
            parse_original_dst(&loopback),
            Some("127.0.0.1:8080".parse().unwrap())
        );
    }

    #[test]
    fn rejects_non_ipv4_or_truncated_original_dst() {
        let v6 = sockaddr_bytes(libc::AF_INET6 as u16, 443, [0, 0, 0, 0]);
        assert!(parse_original_dst(&v6).is_none(), "IPv6 is out of scope");
        assert!(parse_original_dst(&[2, 0, 0, 80]).is_none());
        assert!(parse_original_dst(&[]).is_none());
        assert!(parse_original_dst(&[0u8; 16]).is_none());
    }

    #[test]
    fn relays_via_resolved_destination_and_emits_events() {
        let _guard = crate::events::lock_test_sink();

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_thread = thread::spawn(move || {
            let (mut stream, _) = origin.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
            request
        });

        let (tx, rx) = mpsc::channel::<FlowEvent>();
        set_sink(Some(Arc::new(move |ev: FlowEvent| {
            let _ = tx.send(ev);
        })));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        // The only difference from production is how the destination is
        // recovered: no NAT REDIRECT exists in an unprivileged test.
        let handle = thread::spawn(move || {
            let _ = serve_with(listener, flag, move |_stream, _peer| Ok(origin_addr));
        });

        let mut client = TcpStream::connect(listen_addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client
            .write_all(b"GET /transparent HTTP/1.1\r\nHost: tun.test\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 128];
        let n = client.read(&mut response).unwrap();
        assert!(n > 0, "relay must return the origin response");
        assert!(String::from_utf8_lossy(&response[..n]).contains("pong"));

        let request = origin_thread.join().unwrap();
        assert!(request.starts_with("GET /transparent HTTP/1.1"));

        shutdown.store(true, Ordering::SeqCst);
        let _ = handle.join();
        // Give the connection threads a moment to publish their events.
        thread::sleep(Duration::from_millis(50));
        set_sink(None);

        let mut seen = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            seen.push(ev);
        }
        assert!(
            seen.iter().any(|e| e.direction == Direction::Client
                && e.protocol == AppProtocol::Http
                && e.summary.contains("tun.test")
                && e.summary.contains("/transparent")),
            "expected a dissected HTTP request event, got {:?}",
            seen.iter().map(|e| e.summary.clone()).collect::<Vec<_>>()
        );
        assert!(
            seen.iter().any(|e| e.direction == Direction::Server),
            "expected a server-side event"
        );
    }

    /// Root-only integration test: installs a loopback OUTPUT REDIRECT rule that
    /// matches only the client's fixed source port, so the listener's own dial
    /// to the origin is not redirected recursively.
    #[test]
    #[ignore = "requires root and iptables"]
    fn redirects_loopback_traffic_with_iptables() {
        let uid = unsafe { libc::geteuid() };
        assert_eq!(uid, 0, "run as root (or via su) for this test");
        assert!(
            std::process::Command::new("iptables")
                .args(["-t", "nat", "-L", "OUTPUT"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false),
            "iptables -t nat is required"
        );
        let _guard = crate::events::lock_test_sink();

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_port = origin_addr.port();
        let origin_thread = thread::spawn(move || {
            let (mut stream, _) = origin.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
            request
        });

        let (tx, rx) = mpsc::channel::<FlowEvent>();
        set_sink(Some(Arc::new(move |ev: FlowEvent| {
            let _ = tx.send(ev);
        })));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_port = listener.local_addr().unwrap().port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let handle = thread::spawn(move || {
            let _ = serve_listener(listener, flag);
        });

        // Reserve a client source port, then release it for connect_from().
        let client_port = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let rule = vec![
            "-t".to_string(),
            "nat".to_string(),
            "-A".to_string(),
            "OUTPUT".to_string(),
            "-p".to_string(),
            "tcp".to_string(),
            "-s".to_string(),
            "127.0.0.1".to_string(),
            "--sport".to_string(),
            client_port.to_string(),
            "-d".to_string(),
            "127.0.0.1".to_string(),
            "--dport".to_string(),
            origin_port.to_string(),
            "-j".to_string(),
            "REDIRECT".to_string(),
            "--to-ports".to_string(),
            listener_port.to_string(),
        ];
        let status = std::process::Command::new("iptables")
            .args(&rule)
            .status()
            .expect("run iptables");
        assert!(status.success(), "failed to install REDIRECT rule");
        struct RuleGuard(Vec<String>);
        impl Drop for RuleGuard {
            fn drop(&mut self) {
                let mut del = self.0.clone();
                if let Some(pos) = del.iter().position(|a| a == "-A") {
                    del[pos] = "-D".to_string();
                }
                let _ = std::process::Command::new("iptables").args(&del).status();
            }
        }
        let _rule = RuleGuard(rule);

        let mut client = connect_from(
            SocketAddr::from(([127, 0, 0, 1], client_port)),
            SocketAddr::from(([127, 0, 0, 1], origin_port)),
        )
        .unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client
            .write_all(b"GET /redirected HTTP/1.1\r\nHost: redirected.test\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 128];
        let n = client.read(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response[..n]).contains("pong"));

        let request = origin_thread.join().unwrap();
        assert!(request.starts_with("GET /redirected HTTP/1.1"));

        shutdown.store(true, Ordering::SeqCst);
        let _ = handle.join();
        thread::sleep(Duration::from_millis(50));
        set_sink(None);

        let mut seen = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            seen.push(ev);
        }
        assert!(
            seen.iter().any(|e| e.protocol == AppProtocol::Http
                && e.summary.contains("redirected.test")
                && e.summary.contains("/redirected")),
            "expected the original destination to be recovered and dissected, got {:?}",
            seen.iter().map(|e| e.summary.clone()).collect::<Vec<_>>()
        );
    }

    fn connect_from(src: SocketAddr, dst: SocketAddr) -> io::Result<TcpStream> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let src_sa = sockaddr_in(src);
        let rc = unsafe {
            libc::bind(
                fd,
                &src_sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let dst_sa = sockaddr_in(dst);
        let rc = unsafe {
            libc::connect(
                fd,
                &dst_sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        Ok(unsafe { TcpStream::from_raw_fd(fd) })
    }

    fn sockaddr_in(addr: SocketAddr) -> libc::sockaddr_in {
        let SocketAddr::V4(v4) = addr else {
            panic!("IPv4 only");
        };
        libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: v4.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            },
            sin_zero: [0; 8],
        }
    }
}
