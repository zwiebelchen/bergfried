//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! ICAP (RFC 3507): reading requests, writing answers.

use std::io::{self, BufRead, Read, Write};

const MAX_HEADER: usize = 1024 * 1024;
pub const PIECE: usize = 64 * 1024;

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// start line and header fields of a request or response, order preserved
#[derive(Clone, Debug, Default)]
pub struct Head {
    pub start: String,
    pub fields: Vec<(String, String)>,
}

impl Head {
    pub fn parse(data: &[u8]) -> Head {
        // header bytes are kept as they are (latin-1)
        let text: String = data.iter().map(|b| *b as char).collect();
        let mut lines = text.split("\r\n");
        let start = lines.next().unwrap_or("").to_string();
        let fields = lines
            .filter_map(|x| x.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        Head { start, fields }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|x| x.0.eq_ignore_ascii_case(name)).map(|x| x.1.as_str())
    }

    pub fn remove(&mut self, name: &str) {
        self.fields.retain(|x| !x.0.eq_ignore_ascii_case(name));
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.remove(name);
        self.fields.push((name.into(), value.into()));
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut text = format!("{}\r\n", self.start);
        for (k, v) in &self.fields {
            text.push_str(&format!("{k}: {v}\r\n"));
        }
        text.push_str("\r\n");
        text.chars().map(|c| c as u8).collect()
    }
}

pub struct Message {
    pub method: String,
    pub icap: Head,
    pub request: Option<Head>,
    pub response: Option<Head>,
    pub body: Body,
    pub allow_204: bool,
}

/// chunked body of the message, may still be arriving
pub struct Body {
    pub present: bool,
    preview: bool,
    left: usize,
    pub done: bool,
}

/// None: the connection was closed between two messages
pub fn read_message(reader: &mut impl BufRead) -> io::Result<Option<Message>> {
    let mut raw = Vec::new();
    loop {
        let before = raw.len();
        let got = reader.by_ref().take((MAX_HEADER - before) as u64).read_until(b'\n', &mut raw)?;
        if got == 0 {
            return if raw.is_empty() { Ok(None) } else { Err(bad("header incomplete")) };
        }
        if raw[before..] == *b"\r\n" {
            if before == 0 {
                raw.clear(); // empty line before a message
                continue;
            }
            break;
        }
        if raw.len() >= MAX_HEADER {
            return Err(bad("header too long"));
        }
    }
    let icap = Head::parse(&raw);
    let method = icap.start.split(' ').next().unwrap_or("").to_string();
    let mut parts: Vec<(String, usize)> = Vec::new();
    for item in icap.get("Encapsulated").unwrap_or("").split(',').filter(|x| !x.trim().is_empty()) {
        let (name, offset) = item.trim().split_once('=').ok_or_else(|| bad("Encapsulated"))?;
        parts.push((name.trim().to_ascii_lowercase(), offset.trim().parse().map_err(|_| bad("Encapsulated"))?));
    }
    let (mut request, mut response, mut present) = (None, None, false);
    for (i, (name, offset)) in parts.iter().enumerate() {
        if name.ends_with("-body") {
            present = name != "null-body";
            break;
        }
        let end = parts.get(i + 1).map(|x| x.1).ok_or_else(|| bad("Encapsulated"))?;
        let size = end.checked_sub(*offset).filter(|x| *x <= MAX_HEADER).ok_or_else(|| bad("Encapsulated"))?;
        let mut data = vec![0; size];
        reader.read_exact(&mut data)?;
        match name.as_str() {
            "req-hdr" => request = Some(Head::parse(&data)),
            "res-hdr" => response = Some(Head::parse(&data)),
            _ => {}
        }
    }
    let allow_204 = icap.get("Allow").is_some_and(|x| x.split(',').any(|x| x.trim() == "204"));
    let preview = present && icap.get("Preview").is_some();
    Ok(Some(Message { method, icap, request, response, allow_204, body: Body { present, preview, left: 0, done: !present } }))
}

fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    reader.by_ref().take(4096).read_until(b'\n', &mut line)?;
    if !line.ends_with(b"\n") {
        return Err(bad("chunk header"));
    }
    Ok(String::from_utf8_lossy(&line).trim().to_string())
}

impl Body {
    /// still inside the preview, the client waits for a decision
    pub fn in_preview(&self) -> bool {
        self.preview && !self.done
    }

    /// Next piece of the body, None at its end. After the preview the client
    /// is asked for the rest, unless "stop" is set.
    fn next(&mut self, reader: &mut impl BufRead, writer: &mut impl Write, stop: bool) -> io::Result<Option<Vec<u8>>> {
        while !self.done {
            if self.left == 0 {
                let line = read_line(reader)?;
                let (size, extension) = line.split_once(';').unwrap_or((&line, ""));
                self.left = usize::from_str_radix(size.trim(), 16).map_err(|_| bad("chunk size"))?;
                if self.left == 0 {
                    while !read_line(reader)?.is_empty() {} // trailer
                    if self.preview && !extension.contains("ieof") {
                        self.preview = false;
                        if stop {
                            self.done = true;
                        } else {
                            writer.write_all(b"ICAP/1.0 100 Continue\r\n\r\n")?;
                            writer.flush()?;
                        }
                    } else {
                        self.done = true;
                    }
                    continue;
                }
            }
            let mut data = vec![0; self.left.min(PIECE)];
            let got = reader.read(&mut data)?;
            if got == 0 {
                return Err(bad("body incomplete"));
            }
            data.truncate(got);
            self.left -= got;
            if self.left == 0 && !read_line(reader)?.is_empty() {
                return Err(bad("chunk end"));
            }
            return Ok(Some(data));
        }
        Ok(None)
    }

    pub fn read(&mut self, reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<Option<Vec<u8>>> {
        self.next(reader, writer, false)
    }
}

pub fn write_chunk(writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if !data.is_empty() {
        write!(writer, "{:x}\r\n", data.len())?;
        writer.write_all(data)?;
        writer.write_all(b"\r\n")?;
    }
    Ok(())
}

pub fn write_end(writer: &mut impl Write) -> io::Result<()> {
    writer.write_all(b"0\r\n\r\n")?;
    writer.flush()
}

/// "200 OK" with a changed request ("req") or response ("res")
pub fn write_head(writer: &mut impl Write, istag: &str, kind: &str, head: &Head, body: bool) -> io::Result<()> {
    let data = head.bytes();
    write!(writer, "ICAP/1.0 200 OK\r\nISTag: \"{istag}\"\r\nEncapsulated: {kind}-hdr=0, {}={}\r\n\r\n",
           if body { format!("{kind}-body") } else { "null-body".into() }, data.len())?;
    writer.write_all(&data)?;
    if !body {
        writer.flush()?;
    }
    Ok(())
}

/// Leave the message as it is: 204 when the client accepts it, a copy otherwise.
pub fn unchanged(message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str) -> io::Result<()> {
    if message.body.in_preview() || message.allow_204 {
        if message.body.in_preview() {
            while message.body.next(reader, writer, true)?.is_some() {}
        }
        write!(writer, "ICAP/1.0 204 No Content\r\nISTag: \"{istag}\"\r\nEncapsulated: null-body=0\r\n\r\n")?;
        writer.flush()?;
        while message.body.read(reader, writer)?.is_some() {}
        return Ok(());
    }
    let (kind, head) = match (&message.response, &message.request) {
        (Some(x), _) => ("res", x.clone()),
        (_, Some(x)) => ("req", x.clone()),
        _ => return Err(bad("no header")),
    };
    copy(message, reader, writer, istag, kind, &head, Vec::new())
}

/// new header, original body ("start" was read already)
pub fn copy(message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str, kind: &str,
            head: &Head, start: Vec<u8>) -> io::Result<()> {
    if !message.body.present {
        return write_head(writer, istag, kind, head, false);
    }
    // the answer to a preview ("100 Continue") has to come before the header
    let first = if start.is_empty() { message.body.read(reader, writer)?.unwrap_or_default() } else { start };
    write_head(writer, istag, kind, head, true)?;
    write_chunk(writer, &first)?;
    writer.flush()?;
    while let Some(data) = message.body.read(reader, writer)? {
        write_chunk(writer, &data)?;
        writer.flush()?;
    }
    write_end(writer)
}
