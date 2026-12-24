//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Damaged and malicious input for everything that reads what comes from the internet: no crash, no endless loop, no
//! exploding memory. Short with every build, BERGFRIED_FUZZ=600 cargo test --release fuzz:: takes ten minutes per part.

use crate::{codec, dlp, html, icap, links, mirror, phishing, split_url, urls};
use std::io::{BufReader, Write};
use std::time::{Duration, Instant};

struct Chance(u64);

impl Chance {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end.max(1) as u64) as usize
    }

    fn change(&mut self, seeds: &[Vec<u8>], words: &[&[u8]]) -> Vec<u8> {
        let mut data = seeds[self.below(seeds.len())].clone();
        for _ in 0..1 + self.below(6) {
            let at = self.below(data.len() + 1);
            match self.below(8) {
                0 if at < data.len() => data[at] = self.next() as u8,
                1 if at < data.len() => data[at] ^= 1 << self.below(8),
                2 => data.truncate(at),
                3 => {
                    let end = (at + self.below(40)).min(data.len());
                    data.drain(at..end);
                }
                4 => {
                    let end = (at + self.below(200)).min(data.len());
                    let part = data[at..end].to_vec();
                    for _ in 0..self.below(20) {
                        data.splice(at..at, part.iter().copied());
                    }
                }
                5 => {
                    let other = &seeds[self.below(seeds.len())];
                    data.splice(at.., other[self.below(other.len() + 1)..].iter().copied());
                }
                6 if at + 4 <= data.len() => {
                    let number = [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff, 0xffff_fffe][self.below(7)];
                    data[at..at + 4].copy_from_slice(&number.to_le_bytes());
                }
                _ => {
                    let word = words[self.below(words.len())];
                    data.splice(at..at, word.iter().copied());
                }
            }
        }
        data.truncate(1 << 20);
        data
    }
}

fn run(name: &str, seeds: &[Vec<u8>], words: &[&[u8]], mut test: impl FnMut(&[u8], &mut Chance)) {
    let seconds: f64 = std::env::var("BERGFRIED_FUZZ").ok().and_then(|x| x.parse().ok()).unwrap_or(2.0);
    let fixed = std::env::var("BERGFRIED_FUZZ").is_err();
    let mut chance = Chance(if fixed { 0x9E37_79B9_7F4A_7C15 } else { (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1 });
    let (start, mut count, mut slowest) = (Instant::now(), 0, Duration::ZERO);
    while start.elapsed().as_secs_f64() < seconds {
        let data = chance.change(seeds, words);
        // a crash does not say with what, this file does
        let file = std::env::temp_dir().join(format!("bergfried-fuzz-{name}"));
        if !fixed {
            std::fs::write(&file, &data).unwrap();
        }
        let begin = Instant::now();
        test(&data, &mut chance);
        let time = begin.elapsed();
        if time > slowest {
            slowest = time;
            if !fixed {
                std::fs::copy(&file, file.with_extension("slowest")).ok();
            }
        }
        assert!(time < Duration::from_secs(5), "{name}: {time:?} for {} bytes", data.len());
        count += 1;
    }
    println!("{name}: {count} inputs, slowest {slowest:?}");
}

fn list(items: &[&str]) -> Vec<Vec<u8>> {
    items.iter().map(|x| x.as_bytes().to_vec()).collect()
}

#[test]
fn bomb() {
    // 1617 bytes that become 2 GB
    let bomb = include_bytes!("../testdata/bomb.br");
    assert!(codec::Decoder::new(Some("br")).unwrap().push(bomb).is_err());
    let mut zeros = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    for _ in 0..60 {
        zeros.write_all(&[0; 1 << 20]).unwrap();
    }
    let zeros = zeros.finish().unwrap();
    assert!(zeros.len() < icap::PIECE && codec::Decoder::new(Some("gzip")).unwrap().push(&zeros).is_err());
    // what is only large comes through
    let mut decoder = codec::Decoder::new(Some("gzip")).unwrap();
    assert_eq!(zeros.chunks(4096).map(|x| decoder.push(x).unwrap().len()).sum::<usize>(), 60 << 20);
}

#[test]
fn encodings() {
    let page = b"<!doctype html><html><head><title>Hello</title></head><body>text text text</body></html>".repeat(9);
    let mut brotli = include_bytes!("../testdata/bomb.br").to_vec();
    brotli.truncate(400);
    run("encodings", &[codec::gzip(&page), codec::gzip(b""), brotli], &[b"\x1f\x8b\x08\x00", b"\xff\xff"], |data, chance| {
        for kind in ["gzip", "br"] {
            let mut decoder = codec::Decoder::new(Some(kind)).unwrap();
            let size = 1 + chance.below(data.len());
            for piece in data.chunks(size) {
                match decoder.push(piece) {
                    Ok(x) => assert!(x.len() <= 32 << 20),
                    Err(_) => break,
                }
            }
        }
    });
}

#[test]
fn messages() {
    let seeds = list(&[
        "RESPMOD icap://[::1]/x ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nPreview: 5\r\nEncapsulated: req-hdr=0, res-hdr=39, res-body=82\r\n\r\nGET https://a.example/ HTTP/1.1\r\nA: b\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n5\r\nhello\r\n0\r\n\r\n6\r\n world\r\n0\r\n\r\n",
        "REQMOD icap://x/y ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body=39\r\n\r\nGET https://a.example/ HTTP/1.1\r\nA: b\r\n\r\n",
        "OPTIONS icap://x/y ICAP/1.0\r\n\r\n"]);
    run("messages", &seeds, &[b"\r\n", b"0\r\n\r\n", b"ffffffffffffffff\r\n", b"Encapsulated: ", b"res-hdr=", b"99999999999999999999", b"-1", b"; ieof"], |data, _| {
        let mut reader = BufReader::new(data);
        let mut out = Vec::new();
        for _ in 0..50 {
            let Ok(Some(mut message)) = icap::read_message(&mut reader) else { break };
            for head in [&message.request, &message.response].into_iter().flatten() {
                assert!(head.bytes().len() < 1 << 20);
                mirror::request_head(head, true);
                mirror::response_head(head);
                if let Some(url) = head.start.split(' ').nth(1) {
                    split_url(url);
                }
            }
            while let Ok(Some(x)) = message.body.read(&mut reader, &mut out) {
                assert!(!x.is_empty() && x.len() <= icap::PIECE);
            }
        }
    });
}

#[test]
fn pages() {
    let brands = concat!(env!("CARGO_MANIFEST_DIR"), "/../src/opnsense/data/bergfried/htmlfilter/brands.json");
    let catalog = phishing::Catalog::load(&phishing::Settings { mode: phishing::Mode::Warn, catalog: brands.into(), own: vec![] });
    let seeds = list(&[
        "<!doctype html><html><head><meta charset=utf-8><title>Sign in to your Microsoft account</title><link rel='shortcut icon' href=\"https://www.paypal.com/favicon.ico\"></head><body><form action='/x'><input type='password' name=p></form><img alt='Sparkasse'></body></html>",
        "<!-- c --><script>var a = '<title>';</script><style>a{}</style><title>Sp\u{200b}arka&#115;se &ndash; Micrоsоft</title><textarea name=seed></textarea><svg><title>x</title></svg>",
        "<TITLE>\n KuCōin </TITLE><noscript><input autocomplete=cc-number></noscript>"]);
    run("pages", &seeds, &[b"<", b">", b"\"", b"<!--", b"-->", b"<script", b"</", b"&#", b"&#x10ffff;", b"&#99999999999;", b"<title>", b"\xf0\x9f", b"\xff", b"<input type=password"], |data, chance| {
        if let html::Place::At(x) = html::find_place(data, chance.below(2) == 0) {
            assert!(x <= data.len());
        }
        if let Some(found) = catalog.judge("login.pages.dev", data) {
            assert!(!urls::phishing_page("x", &found.text(), None, "de").contains("<script"));
        }
        let text = String::from_utf8_lossy(data);
        html::allow_script(&text, "'nonce-x'");
        html::allow_style(&text, "https://x");
        html::nonce(&text);
    });
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut index) = (Vec::new(), Vec::new());
    for (name, data) in files {
        let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(data).unwrap();
        let packed = packed.finish().unwrap();
        let mut head = vec![20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        head.extend((packed.len() as u32).to_le_bytes());
        head.extend((data.len() as u32).to_le_bytes());
        head.extend((name.len() as u16).to_le_bytes());
        head.extend([0, 0]);
        index.extend(b"PK\x01\x02\x14\x00");
        index.extend(&head);
        index.extend([0; 10]);
        index.extend((out.len() as u32).to_le_bytes());
        index.extend(name.as_bytes());
        out.extend(b"PK\x03\x04");
        out.extend(&head);
        out.extend(name.as_bytes());
        out.extend(&packed);
    }
    let (start, count) = (out.len() as u32, files.len() as u16);
    out.extend(&index);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend((index.len() as u32).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0, 0]);
    out
}

#[test]
fn uploads() {
    let rule = dlp::Dlp::parse(r#"{"rules": [{"name": "Banks", "block": true, "kinds": ["iban", "card"], "count": 1, "words": ["Projekt Titan"], "patterns": ["KD-[0-9]{6}"]}]}"#, "").unwrap();
    let document = zip(&[("word/document.xml", b"<w:t>DE89370400440532013000</w:t><w:t>Projekt &amp; Titan</w:t>")]);
    let nested = zip(&[("a.docx", &document), ("b.txt", b"4111111111111111")]);
    let mut form = b"--xx\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.zip\"\r\n\r\n".to_vec();
    form.extend(&nested);
    form.extend(b"\r\n--xx\r\nContent-Type: multipart/mixed; boundary=yy\r\n\r\n--yy\r\n\r\nDE89370400440532013000\r\n--yy--\r\n--xx--\r\n");
    let mut seeds = vec![document, nested.clone(), form, codec::gzip(&nested)];
    seeds.extend(list(&["a=DE89+3704+0044+0532+0130+00&b=4111%201111%201111%201111", r#"{"t":"{\"x\":\"Projekt\\u0020Titan\"}", "f": "UEsDBBQAAAAIAA=="}"#, "{\\rtf1 Projekt \\'41 \\u8364? Titan}", "\u{feff}\0D\0E\08\09"]));
    // a found PDF is read by a process of its own, which this test does not have
    let kinds = ["text/plain", "multipart/form-data; boundary=xx", "application/json", "application/x-www-form-urlencoded", "application/zip", "multipart/mixed; boundary=", "text/html"];
    assert_eq!(rule.check("192.168.1.5".parse().unwrap(), "x.example", &head(kinds[4]), "/a", &seeds[1]).len(), 1);
    run("uploads", &seeds, &[b"PK\x01\x02", b"PK\x05\x06", b"PK\x03\x04", b"--xx", b"--xx--", b"--yy", b"\r\n\r\n", b"%", b"\\u", b"\\ud800", b"\xff\xfe", b"\x1f\x8b\x08\x00", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"], |data, chance| {
        if data.windows(4).any(|x| x == b"%PDF") {
            return;
        }
        rule.check("192.168.1.5".parse().unwrap(), "x.example", &head(kinds[chance.below(kinds.len())]), "/a/b?c", data);
    });
}

fn head(kind: &str) -> icap::Head {
    let mut head = icap::Head::default();
    head.set("Content-Type", kind);
    head
}

#[test]
fn addresses() {
    let file = std::env::temp_dir().join(format!("bergfried-fuzz-links-{}", std::process::id()));
    std::fs::write(&file, "github.com/a/b/raw/main/x.exe\ndrive.google.com/file/d/1234567890abcdefghijkl/view\nx.example/%41?b=c\nx.example/äö\n").unwrap();
    let known = links::Links::load(&[file.to_str().unwrap().to_string()]);
    std::fs::remove_file(&file).ok();
    let seeds = list(&["https://github.com/a/b/raw/refs/heads/main/x.exe", "https://drive.google.com/uc?export=download&id=1234567890abcdefghijkl", "http://user:pw@[2001:db8::1]:8080/a/../b/./%2e%2e/c?d#e", "x.example:443", "https://www.dropbox.com/s/x/y?dl=1"]);
    run("addresses", &seeds, &[b"/", b"..", b"%", b"%00", b"%zz", b"?", b"#", b"@", b":", b"[", b"]", b"\xc3", b"//"], |data, _| {
        let text = String::from_utf8_lossy(data);
        if let Some((_, host, path)) = split_url(&text) {
            known.contains(&host, path);
            // nobody comes past a rule by writing the same address in another way
            let once = urls::normalize(path);
            let before = once.split('?').next().unwrap();
            assert!(!before.contains("//") && !before.split('/').any(|x| x == "." || x == ".."), "{path:?} {once:?}");
            for page in [urls::page(&host, &text, "de"), urls::malicious_page(&host, &text, "en"), urls::attack_page(&host, &text, "de"), urls::data_page(&host, &text, "de")] {
                assert!(!page.contains(&*text) || !text.contains('<'));
            }
        }
        urls::parse_network(&text);
    });
}
