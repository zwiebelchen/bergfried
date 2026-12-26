//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! The malware scan of the web proxy when its failure must not stop the traffic. "bypass=on" of Squid only helps
//! while nobody listens there. A scanner that answers "500 Server error" (ClamAV is away, no space on the disk)
//! stops the transfer, because Squid has already given the body away. So it passes through here: a copy waits until
//! the scanner has decided, and goes on when it could not.

use crate::budget::Share;
use crate::icap::{self, Body, Head, Message};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::time::Duration;

/// larger files are scanned, too, but they stop when the scan fails
const MAX_COPY: usize = 16 * 1024 * 1024;
const STEP: usize = 1024 * 1024;
const CONNECT: Duration = Duration::from_secs(5);
/// ClamAV takes this long at most for one file
const ANSWER: Duration = Duration::from_secs(300);

enum Piece {
    /// status and header of the answer
    Head(u16, Head),
    Data(Vec<u8>),
}

/// "icap://[::1]:1344/avscan"
fn server(url: &str) -> Option<String> {
    let host = url.strip_prefix("icap://")?.split('/').next()?;
    let port = host.rsplit_once(':').is_some_and(|x| !x.1.is_empty() && x.1.bytes().all(|c| c.is_ascii_digit()));
    Some(if port { host.to_string() } else { format!("{host}:1344") })
}

fn connect(url: &str) -> io::Result<TcpStream> {
    let name = server(url).ok_or_else(|| io::Error::other("address of the malware scan"))?;
    let mut last = io::Error::other("address of the malware scan");
    for address in name.to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, CONNECT) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                stream.set_write_timeout(Some(ANSWER))?;
                stream.set_read_timeout(Some(ANSWER))?;
                return Ok(stream);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// what the scanner says, in a thread of its own: it may answer before it has everything
fn listen(stream: TcpStream, to: Sender<Piece>) -> Option<()> {
    let mut reader = BufReader::new(stream);
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        if reader.by_ref().take(65536).read_until(b'\n', &mut raw).ok()? == 0 || raw.len() > 65536 {
            return None;
        }
    }
    let head = Head::parse(&raw[..raw.len() - 4]);
    let status = head.start.split(' ').nth(1)?.parse().ok()?;
    to.send(Piece::Head(status, head)).ok()?;
    loop {
        let mut data = vec![0; icap::PIECE];
        let got = reader.read(&mut data).ok().filter(|x| *x > 0)?;
        data.truncate(got);
        to.send(Piece::Data(data)).ok()?;
    }
}

fn question(url: &str, message: &Message, allow: bool) -> Vec<u8> {
    let mut icap = Head { start: format!("RESPMOD {url} ICAP/1.0"), fields: message.icap.fields.clone() };
    for name in ["Preview", "Allow", "Encapsulated", "Connection", "Host"] {
        icap.remove(name);
    }
    icap.set("Host", server(url).as_deref().unwrap_or("localhost"));
    icap.set("Connection", "close");
    if allow {
        icap.set("Allow", "204");
    }
    let (mut parts, mut heads) = (Vec::new(), Vec::new());
    for (name, head) in [("req-hdr", &message.request), ("res-hdr", &message.response)] {
        if let Some(head) = head {
            parts.push(format!("{name}={}", heads.len()));
            heads.extend(head.bytes());
        }
    }
    parts.push(format!("{}={}", if message.body.present { "res-body" } else { "null-body" }, heads.len()));
    icap.set("Encapsulated", &parts.join(", "));
    [icap.bytes(), heads].concat()
}

/// the copy of a body, as long as there is room for it
struct Kept<'a> {
    data: Option<Vec<u8>>,
    reserved: usize,
    share: Share<'a>,
}

impl Kept<'_> {
    fn reserve(&mut self, size: usize) -> bool {
        while self.reserved < size {
            if size > MAX_COPY || !self.share.grow(STEP, Duration::ZERO) {
                return false;
            }
            self.reserved += STEP;
        }
        true
    }

    fn add(&mut self, data: &[u8]) {
        let size = self.data.as_ref().map_or(0, |x| x.len() + data.len());
        if self.reserve(size) {
            if let Some(kept) = &mut self.data {
                kept.extend_from_slice(data);
            }
        } else {
            self.data = None;
        }
    }
}

/// :return: false: the connection of Squid is over
pub fn relay(url: &str, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str, share: Share) -> io::Result<bool> {
    let mut kept = Kept { data: Some(Vec::new()), reserved: 0, share };
    let length = message.response.as_ref().and_then(|x| x.get("Content-Length")).and_then(|x| x.parse::<usize>().ok());
    // "nothing found" without the body is only possible when we still have it
    let allow = !message.body.present || length.is_some_and(|x| kept.reserve(x));
    let stream = match connect(url) {
        Ok(x) => x,
        Err(_) => return passed(message, reader, writer, istag, kept).map(|_| true),
    };
    let (to, from) = mpsc::channel();
    let ears = stream.try_clone()?;
    let result = std::thread::scope(|scope| {
        scope.spawn(move || listen(ears, to));
        let result = talk(url, message, reader, writer, istag, kept, allow, &stream, &from);
        // also ends the thread
        let _ = stream.shutdown(Shutdown::Both);
        result
    });
    result
}

#[allow(clippy::too_many_arguments)]
fn talk(url: &str, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str, mut kept: Kept, allow: bool,
        stream: &TcpStream, from: &Receiver<Piece>) -> io::Result<bool> {
    let mut to = stream;
    let mut hears = to.write_all(&question(url, message, allow)).is_ok();
    let mut answer = None;
    while answer.is_none() {
        // never in the middle of the preview, Squid still waits for "continue"
        if !message.body.in_preview() {
            match from.try_recv() {
                Ok(Piece::Head(status, head)) => {
                    answer = Some((status, head));
                    break;
                }
                Err(TryRecvError::Disconnected) => break,
                _ => {}
            }
        }
        let Some(data) = message.body.read(reader, writer)? else { break };
        kept.add(&data);
        hears = hears && icap::write_chunk(&mut to, &data).is_ok();
    }
    if answer.is_none() && message.body.done {
        if message.body.present && hears {
            let _ = icap::write_end(&mut to);
        }
        if let Ok(Piece::Head(status, head)) = from.recv_timeout(ANSWER) {
            answer = Some((status, head));
        }
    }
    match answer {
        Some((200, mut head)) => {
            head.set("Connection", "close");
            writer.write_all(&head.bytes())?;
            forward(&mut message.body, reader, writer, &mut to, from)?;
            Ok(false)
        }
        // nothing found
        _ => passed(message, reader, writer, istag, kept).map(|_| true),
    }
}

/// a changed answer, or a file that is too large to wait for: it arrives while we still send
fn forward(body: &mut Body, reader: &mut impl BufRead, writer: &mut impl Write, to: &mut &TcpStream, from: &Receiver<Piece>) -> io::Result<()> {
    let mut hears = true;
    loop {
        while let Ok(Piece::Data(data)) = from.try_recv() {
            writer.write_all(&data)?;
        }
        writer.flush()?;
        // Squid only reads the answer from now on, there is no "continue" any more
        let Some(data) = body.read(reader, &mut io::sink())? else { break };
        hears = hears && icap::write_chunk(to, &data).is_ok();
    }
    if hears {
        let _ = icap::write_end(to);
    }
    loop {
        match from.recv_timeout(ANSWER) {
            Ok(Piece::Data(data)) => writer.write_all(&data)?,
            Err(RecvTimeoutError::Timeout) => return Err(io::Error::other("the malware scan does not go on")),
            _ => return writer.flush(),
        }
        writer.flush()?;
    }
}

/// as the server sent it
fn passed(message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str, kept: Kept) -> io::Result<()> {
    if message.allow_204 && message.body.done {
        write!(writer, "ICAP/1.0 204 No Content\r\nISTag: \"{istag}\"\r\nEncapsulated: null-body=0\r\n\r\n")?;
        return writer.flush();
    }
    let head = message.response.clone().ok_or_else(|| io::Error::other("no header"))?;
    let start = kept.data.ok_or_else(|| io::Error::other("the malware scan failed, the file was too large to keep"))?;
    if message.body.done && start.is_empty() {
        icap::write_head(writer, istag, "res", &head, message.body.present)?;
        return if message.body.present { icap::write_end(writer) } else { Ok(()) };
    }
    icap::copy(message, reader, writer, istag, "res", &head, start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(server("icap://[::1]:1344/avscan").as_deref(), Some("[::1]:1344"));
        assert_eq!(server("icap://127.0.0.1/avscan").as_deref(), Some("127.0.0.1:1344"));
        assert_eq!(server("icap://[::1]/avscan").as_deref(), Some("[::1]:1344"));
        assert_eq!(server("http://a/"), None);
    }
}
