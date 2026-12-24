//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Content encodings: decode while data arrives, encode as gzip.

use flate2::{write::GzEncoder, write::MultiGzDecoder, Compression};
use std::io::{self, Write};

/// What one piece (64 KB) may become. Less than two kilobytes of brotli can hold gigabytes: a page like that would take
/// all the memory of the firewall.
const MAX_UNPACKED: usize = 32 * 1024 * 1024;

#[derive(Default)]
pub struct Unpacked(Vec<u8>);

impl Write for Unpacked {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.len() + data.len() > MAX_UNPACKED {
            return Err(io::Error::other("unpacks to far too much"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub enum Decoder {
    Plain,
    Gzip(Box<MultiGzDecoder<Unpacked>>),
    Brotli(Box<brotli_decompressor::DecompressorWriter<Unpacked>>),
}

impl Decoder {
    /// None: encoding not supported, the response has to stay as it is
    pub fn new(encoding: Option<&str>) -> Option<Decoder> {
        match encoding.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "" | "identity" => Some(Decoder::Plain),
            "gzip" | "x-gzip" => Some(Decoder::Gzip(Box::new(MultiGzDecoder::new(Unpacked::default())))),
            "br" => Some(Decoder::Brotli(Box::new(brotli_decompressor::DecompressorWriter::new(Unpacked::default(), 64 * 1024)))),
            _ => None,
        }
    }

    pub fn push(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Decoder::Plain => Ok(data.to_vec()),
            Decoder::Gzip(x) => {
                x.write_all(data)?;
                x.flush()?;
                Ok(std::mem::take(&mut x.get_mut().0))
            }
            Decoder::Brotli(x) => {
                x.write_all(data)?;
                x.flush()?;
                Ok(std::mem::take(&mut x.get_mut().0))
            }
        }
    }
}

pub enum Encoder {
    Plain,
    Gzip(GzEncoder<Vec<u8>>),
}

impl Encoder {
    pub fn new(gzip: bool) -> Encoder {
        if gzip {
            Encoder::Gzip(GzEncoder::new(Vec::new(), Compression::fast()))
        } else {
            Encoder::Plain
        }
    }

    /// everything pushed so far can be displayed by the client
    pub fn push(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Encoder::Plain => Ok(data.to_vec()),
            Encoder::Gzip(x) => {
                if !data.is_empty() {
                    x.write_all(data)?;
                    x.flush()?;
                }
                Ok(std::mem::take(x.get_mut()))
            }
        }
    }

    pub fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Encoder::Plain => Ok(Vec::new()),
            Encoder::Gzip(x) => x.finish(),
        }
    }
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    let _ = encoder.write_all(data);
    encoder.finish().unwrap_or_default()
}
