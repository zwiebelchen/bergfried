//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Intrusion prevention for decrypted traffic. Squid shows us requests and
//! answers in plain text; they are written as ordinary HTTP connections to a
//! tap interface on which an unmodified Suricata listens. Its alerts come back
//! through a socket.
//!
//!   client address   the real one, so rules for networks and users apply
//!   server address   made up (198.18.0.0/15 or 2001:2::/48, reserved for
//!                    tests), it is the number of the connection
//!
//! The traffic does not wait for Suricata. An alert of a blocking rule ends
//! the transfer and keeps the client away from this server for a while.

use crate::icap::Head;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// alerts with this generator number come from rules that block (lib/inspection.py)
pub const BLOCK_GID: u64 = 3301;
/// the rule that answers our own test connections, see Mirror::test
pub const TEST_GID: u64 = 3302;
const TEST_HOST: &str = "bergfried-check.invalid";
/// so long an answer of Suricata counts
const WATCHING: Duration = Duration::from_secs(20);
/// how much of a body Suricata gets to see
pub const MAX_BODY: usize = 1024 * 1024;
const SEGMENT: usize = 1400;
const REMEMBER: Duration = Duration::from_secs(60);
const BAN: Duration = Duration::from_secs(600);
const REPEAT: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 50_000;
const MAX_JOURNAL: u64 = 5 * 1024 * 1024;

#[derive(Clone, Debug, Default, Hash, PartialEq, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    /// "/dev/tap3301" on FreeBSD, "tap:name" on Linux (tests), empty: off
    pub device: String,
    pub socket: String,
    pub events: String,
}

struct Transfer {
    client: IpAddr,
    host: String,
    stopped: AtomicBool,
    since: Instant,
}

pub struct Mirror {
    settings: Settings,
    device: Mutex<Option<File>>,
    retry: Mutex<Option<Instant>>,
    next: AtomicU32,
    transfers: Mutex<HashMap<u32, Arc<Transfer>>>,
    bans: Mutex<HashMap<(IpAddr, String), (Instant, String)>>,
    recent: Mutex<HashMap<(IpAddr, String, u64), Instant>>,
    answered: Mutex<Option<Instant>>,
    pub sent: AtomicU64,
    pub lost: AtomicU64,
    pub alerts: AtomicU64,
    pub blocked: AtomicU64,
}

#[cfg(target_os = "linux")]
fn open_device(name: &str) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
    }
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request = [0u8; 40];
    let name = name.trim_start_matches("tap:").as_bytes();
    request[..name.len().min(15)].copy_from_slice(&name[..name.len().min(15)]);
    request[16..18].copy_from_slice(&0x1002u16.to_ne_bytes()); // IFF_TAP | IFF_NO_PI
    if unsafe { ioctl(file.as_raw_fd(), 0x4004_54ca, request.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn open_device(name: &str) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(name)
}

impl Mirror {
    pub fn new(settings: Settings) -> Arc<Mirror> {
        let mirror = Arc::new(Mirror {
            settings, device: Mutex::default(), retry: Mutex::default(), next: AtomicU32::new(1), transfers: Mutex::default(),
            bans: Mutex::default(), recent: Mutex::default(), answered: Mutex::default(), sent: AtomicU64::new(0), lost: AtomicU64::new(0),
            alerts: AtomicU64::new(0), blocked: AtomicU64::new(0),
        });
        if mirror.active() {
            // Suricata starts after us and expects an interface that is in use
            mirror.send(&[]);
            let weak = Arc::downgrade(&mirror);
            let path = mirror.settings.socket.clone();
            std::thread::spawn(move || {
                let _ = std::fs::remove_file(&path);
                let socket = match UnixDatagram::bind(&path) {
                    Ok(x) => x,
                    Err(e) => return eprintln!("{path}: {e}"),
                };
                let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buffer = vec![0; 256 * 1024];
                // ends when the settings change and nobody holds this mirror any more
                while let Some(mirror) = weak.upgrade() {
                    if let Ok(size) = socket.recv(&mut buffer) {
                        for line in buffer[..size].split(|x| *x == b'\n').filter(|x| !x.is_empty()) {
                            mirror.alert(line);
                        }
                    } else {
                        mirror.forget();
                    }
                }
            });
        }
        mirror
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn active(&self) -> bool {
        !self.settings.device.is_empty()
    }

    pub fn attached(&self) -> bool {
        self.device.lock().unwrap().is_some()
    }

    /// Does Suricata really inspect what we show it? A request of our own that a rule of
    /// its own reports (lib/backends/inspection.py), sent every few seconds.
    pub fn test(self: &Arc<Self>) {
        if self.active() {
            let mut connection = self.connect(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), TEST_HOST);
            connection.client(format!("GET /check HTTP/1.1\r\nHost: {TEST_HOST}\r\n\r\n").as_bytes());
            connection.server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    }

    pub fn watching(&self) -> bool {
        self.answered.lock().unwrap().is_some_and(|x| x.elapsed() < WATCHING)
    }

    /// an empty frame only opens the device
    fn send(&self, frame: &[u8]) {
        let mut device = self.device.lock().unwrap();
        if device.is_none() {
            let mut retry = self.retry.lock().unwrap();
            if retry.is_none_or(|x| x.elapsed() > Duration::from_secs(5)) {
                *retry = Some(Instant::now());
                match open_device(&self.settings.device) {
                    Ok(x) => *device = Some(x),
                    Err(e) => eprintln!("{}: {e}", self.settings.device),
                }
            }
        }
        if frame.is_empty() {
            return;
        }
        match device.as_mut().map(|x| x.write_all(frame)) {
            Some(Ok(())) => {
                self.sent.fetch_add(1, Relaxed);
            }
            Some(Err(e)) => {
                self.lost.fetch_add(1, Relaxed);
                // the interface is gone: open it again. A full queue only loses this packet.
                if !matches!(e.raw_os_error(), Some(55 | 105)) {
                    *device = None;
                }
            }
            None => {
                self.lost.fetch_add(1, Relaxed);
            }
        }
    }

    fn forget(&self) {
        self.transfers.lock().unwrap().retain(|_, x| x.since.elapsed() < REMEMBER || Arc::strong_count(x) > 1);
        self.bans.lock().unwrap().retain(|_, x| x.0.elapsed() < BAN);
        self.recent.lock().unwrap().retain(|_, x| x.elapsed() < REPEAT);
    }

    /// the rule that made this client lose this server
    pub fn banned(&self, client: IpAddr, host: &str) -> Option<String> {
        if !self.active() {
            return None;
        }
        self.bans.lock().unwrap().get(&(client.to_canonical(), host.to_string()))
            .filter(|x| x.0.elapsed() < BAN).map(|x| x.1.clone())
    }

    fn alert(&self, line: &[u8]) {
        let Ok(data) = serde_json::from_slice::<serde_json::Value>(line) else { return };
        if data["event_type"] != "alert" {
            return;
        }
        if data["alert"]["gid"].as_u64() == Some(TEST_GID) {
            *self.answered.lock().unwrap() = Some(Instant::now());
            return;
        }
        let number = |address: &str, port: &str| {
            number_of(data[address].as_str()?.parse().ok()?, data[port].as_u64()? as u16)
        };
        let Some(id) = number("dest_ip", "src_port").or_else(|| number("src_ip", "dest_port")) else { return };
        let Some(transfer) = self.transfers.lock().unwrap().get(&id).cloned() else { return };
        if transfer.host == TEST_HOST {
            return; // a rule that likes every request
        }
        let alert = &data["alert"];
        let sid = alert["signature_id"].as_u64().unwrap_or(0);
        let signature = alert["signature"].as_str().unwrap_or("");
        let block = alert["gid"].as_u64() == Some(BLOCK_GID);
        self.alerts.fetch_add(1, Relaxed);
        if block {
            if !transfer.stopped.swap(true, Relaxed) {
                self.blocked.fetch_add(1, Relaxed);
            }
            let mut bans = self.bans.lock().unwrap();
            if bans.len() < MAX_ENTRIES {
                bans.insert((transfer.client, transfer.host.clone()), (Instant::now(), signature.to_string()));
            }
        }
        // request and answer are inspected separately, a rule may report both
        let mut recent = self.recent.lock().unwrap();
        let key = (transfer.client, transfer.host.clone(), sid);
        if recent.get(&key).is_some_and(|x| x.elapsed() < REPEAT) || recent.len() >= MAX_ENTRIES {
            return;
        }
        recent.insert(key, Instant::now());
        drop(recent);
        self.journal(&serde_json::json!({"time": crate::now(), "src": transfer.client.to_string(), "host": transfer.host,
            "sid": sid, "signature": signature, "severity": alert["severity"], "blocked": block}));
    }

    fn journal(&self, line: &serde_json::Value) {
        let filename = &self.settings.events;
        if filename.is_empty() {
            return;
        }
        if std::fs::metadata(filename).is_ok_and(|x| x.len() > MAX_JOURNAL) {
            let _ = std::fs::rename(filename, format!("{filename}.0"));
        }
        let file = OpenOptions::new().create(true).append(true).open(filename);
        if let Err(e) = file.and_then(|mut x| x.write_all(format!("{line}\n").as_bytes())) {
            eprintln!("{filename}: {e}");
        }
    }

    pub fn connect(self: &Arc<Self>, client: IpAddr, host: &str) -> Connection {
        let client = client.to_canonical();
        let id = self.next.fetch_add(1, Relaxed);
        let transfer = Arc::new(Transfer { client, host: host.into(), stopped: AtomicBool::new(false), since: Instant::now() });
        let mut transfers = self.transfers.lock().unwrap();
        if transfers.len() < MAX_ENTRIES {
            transfers.insert(id, transfer.clone());
        }
        drop(transfers);
        let (server, port) = address_of(id, client.is_ipv6());
        let mut result = Connection { mirror: self.clone(), transfer, server, port, next: [1000, 5000], open: true };
        result.packet(0, SYN, &[]);
        result.next[0] += 1;
        result.packet(1, SYN | ACK, &[]);
        result.next[1] += 1;
        result.packet(0, ACK, &[]);
        result
    }
}

const FIN: u8 = 1;
const SYN: u8 = 2;
const PSH: u8 = 8;
const ACK: u8 = 16;

fn address_of(id: u32, v6: bool) -> (IpAddr, u16) {
    let port = 20_000 + ((id >> 17) % 40_000) as u16;
    let low = id & 0x1_ffff;
    let server = if v6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, (low >> 16) as u16, low as u16))
    } else {
        IpAddr::V4(Ipv4Addr::from(0xc612_0000 | low))
    };
    (server, port)
}

/// the reverse, None for other addresses
fn number_of(server: IpAddr, port: u16) -> Option<u32> {
    let low = match server {
        IpAddr::V4(x) if u32::from(x) >> 17 == 0xc612_0000 >> 17 => u32::from(x) & 0x1_ffff,
        IpAddr::V6(x) if x.segments()[..6] == [0x2001, 2, 0, 0, 0, 0] => {
            (u32::from(x.segments()[6]) << 16 | u32::from(x.segments()[7])) & 0x1_ffff
        }
        _ => return None,
    };
    Some(u32::from(port.checked_sub(20_000)?) << 17 | low)
}

fn sum(data: &[u8]) -> u32 {
    data.chunks(2).map(|x| u32::from(x[0]) << 8 | u32::from(*x.get(1).unwrap_or(&0))).sum()
}

fn checksum(mut value: u32) -> [u8; 2] {
    while value >> 16 != 0 {
        value = (value & 0xffff) + (value >> 16);
    }
    (!(value as u16)).to_be_bytes()
}

/// one connection as Suricata sees it
pub struct Connection {
    mirror: Arc<Mirror>,
    transfer: Arc<Transfer>,
    server: IpAddr,
    port: u16,
    next: [u32; 2],
    open: bool,
}

impl Connection {
    /// from: 0 client, 1 server
    fn packet(&self, from: usize, flags: u8, data: &[u8]) {
        let mut tcp = Vec::with_capacity(20 + data.len());
        let ports = if from == 0 { [self.port, 80] } else { [80, self.port] };
        tcp.extend(ports[0].to_be_bytes());
        tcp.extend(ports[1].to_be_bytes());
        tcp.extend(self.next[from].to_be_bytes());
        tcp.extend(if flags & ACK == 0 { 0 } else { self.next[1 - from] }.to_be_bytes());
        tcp.extend([5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
        tcp.extend(data);
        let mut frame = Vec::with_capacity(54 + tcp.len());
        // no address of ours: the network stack of the firewall drops the frame
        frame.extend([2, 0xbf, 0, 0, 0, 2, 2, 0xbf, 0, 0, 0, 1]);
        let ends = if from == 0 { [self.transfer.client, self.server] } else { [self.server, self.transfer.client] };
        let pseudo = match ends {
            [IpAddr::V4(src), IpAddr::V4(dst)] => {
                frame.extend([8, 0]);
                let mut ip = vec![0x45, 0];
                ip.extend((20 + tcp.len() as u16).to_be_bytes());
                ip.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
                ip.extend(src.octets());
                ip.extend(dst.octets());
                let check = checksum(sum(&ip));
                ip[10..12].copy_from_slice(&check);
                frame.extend(&ip);
                sum(&ip[12..20])
            }
            [IpAddr::V6(src), IpAddr::V6(dst)] => {
                frame.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
                frame.extend((tcp.len() as u16).to_be_bytes());
                frame.extend([6, 64]);
                frame.extend(src.octets());
                frame.extend(dst.octets());
                sum(&src.octets()) + sum(&dst.octets())
            }
            _ => return,
        };
        let check = checksum(pseudo + 6 + tcp.len() as u32 + sum(&tcp));
        tcp[16..18].copy_from_slice(&check);
        frame.extend(&tcp);
        self.mirror.send(&frame);
    }

    fn write(&mut self, from: usize, data: &[u8]) {
        for part in data.chunks(SEGMENT) {
            self.packet(from, ACK | PSH, part);
            self.next[from] = self.next[from].wrapping_add(part.len() as u32);
        }
        if !data.is_empty() {
            // only confirmed data is inspected
            self.packet(1 - from, ACK, &[]);
        }
    }

    pub fn client(&mut self, data: &[u8]) {
        self.write(0, data);
    }

    pub fn server(&mut self, data: &[u8]) {
        self.write(1, data);
    }

    /// did a blocking rule match?
    pub fn stopped(&self) -> bool {
        self.transfer.stopped.load(Relaxed)
    }

    pub fn close(&mut self) {
        if std::mem::replace(&mut self.open, false) {
            self.packet(1, FIN | ACK, &[]);
            self.next[1] = self.next[1].wrapping_add(1);
            self.packet(0, FIN | ACK, &[]);
            self.next[0] = self.next[0].wrapping_add(1);
            self.packet(1, ACK, &[]);
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close();
    }
}

/// the request as a server would get it: path instead of the full address, length known or in chunks
pub fn request_head(request: &Head, body: bool) -> (Vec<u8>, bool) {
    let mut head = request.clone();
    let words: Vec<String> = head.start.split(' ').map(str::to_string).collect();
    if let [method, url, version] = &words[..] {
        if let Some((_, _, path)) = crate::split_url(url) {
            let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
            head.start = format!("{method} {path} {version}");
        }
    }
    head.remove("Transfer-Encoding");
    let known = head.get("Content-Length").is_some();
    let chunked = body && !known;
    if chunked {
        head.set("Transfer-Encoding", "chunked");
    } else if !body && known {
        head.set("Content-Length", "0");
    }
    (head.bytes(), chunked)
}

/// the end of the connection is the end of the body
pub fn response_head(response: &Head) -> Vec<u8> {
    let mut head = response.clone();
    for name in ["Transfer-Encoding", "Content-Length", "Connection"] {
        head.remove(name);
    }
    head.set("Connection", "close");
    head.bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for id in [1u32, 0x1_ffff, 0x2_0000, 0x1234_5678] {
            for v6 in [false, true] {
                let (server, port) = address_of(id, v6);
                assert_eq!(number_of(server, port), Some(id % (40_000 << 17)), "{server} {port}");
            }
        }
        assert_eq!(number_of("192.0.2.1".parse().unwrap(), 20_001), None);
        assert_eq!(number_of("198.20.0.1".parse().unwrap(), 20_001), None);
    }

    #[test]
    fn checksums() {
        // example of RFC 1071
        assert_eq!(checksum(sum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7])), [0x22, 0x0d]);
    }

    #[test]
    fn heads() {
        let mut head = Head { start: "POST https://a.example/x?y HTTP/1.1".into(), fields: vec![("Host".into(), "a.example".into())] };
        let (data, chunked) = request_head(&head, true);
        assert!(chunked && data.starts_with(b"POST /x?y HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n"));
        head.set("Content-Length", "5");
        assert!(!request_head(&head, true).1);
        assert!(String::from_utf8(request_head(&head, false).0).unwrap().contains("Content-Length: 0"));
    }

    #[test]
    fn alerts() {
        let mirror = Mirror::new(Settings::default());
        let mut settings = Settings { device: "none".into(), ..Default::default() };
        settings.events = String::new();
        let mirror = Arc::new(Mirror { settings, ..Arc::into_inner(mirror).unwrap() });
        let client: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let one = mirror.connect(client, "evil.example");
        let text = |gid: u64, port: u16| format!(r#"{{"event_type":"alert","src_ip":"{}","src_port":80,"dest_ip":"192.0.2.7",
            "dest_port":{port},"alert":{{"gid":{gid},"signature_id":7,"signature":"ET X","severity":1}}}}"#, one.server);
        assert!(!mirror.watching());
        mirror.alert(text(TEST_GID, one.port).as_bytes());
        assert!(mirror.watching() && mirror.alerts.load(Relaxed) == 0);
        mirror.alert(text(1, one.port).as_bytes());
        assert!(!one.stopped() && mirror.banned(client, "evil.example").is_none());
        mirror.alert(text(BLOCK_GID, one.port + 1).as_bytes());
        assert!(!one.stopped());
        mirror.alert(text(BLOCK_GID, one.port).as_bytes());
        assert!(one.stopped() && mirror.banned(client, "evil.example").as_deref() == Some("ET X"));
        assert!(mirror.banned(client, "good.example").is_none() && mirror.banned("192.0.2.8".parse().unwrap(), "evil.example").is_none());
    }
}
