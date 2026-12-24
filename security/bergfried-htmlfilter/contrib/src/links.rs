//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Single malicious addresses under names that can not be blocked as a whole: a file on GitHub, a form on
//! Google Docs, a short link. The lists have some hundred thousand entries, "name/path" one per line; only a
//! number of 64 bits is kept of each.

use crate::urls::normalize;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[derive(Default)]
pub struct Links {
    /// names with at least one entry, everything else is decided at once
    hosts: HashSet<String>,
    entries: Vec<u64>,
}

const START: u64 = 0xcbf2_9ce4_8422_2325;
/// at the end of an entry with "/" at its end: it only means this address, nothing below it
const EXACT: &str = "/$";

/// FNV-1a, can be continued with the next part
fn hash(start: u64, text: &str) -> u64 {
    text.bytes().fold(start, |x, b| (x ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3))
}

/// the number of a document of Google, the same in all addresses of it
fn document(path: &str) -> Option<&str> {
    path.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).find(|x| x.len() >= 25)
}

/// one address for what the service shows under several
fn canonical(host: &str, path: &str) -> (String, String) {
    let host = host.trim_end_matches('.').to_lowercase();
    let host = host.split_once(':').map_or(host.as_str(), |x| x.0).to_string();
    let path = path.split('#').next().unwrap_or("");
    let path = if path.starts_with('/') { normalize(path) } else { normalize(&format!("/{path}")) };
    match host.as_str() {
        "drive.google.com" | "docs.google.com" | "drive.usercontent.google.com" => {
            if let Some(x) = document(&path) {
                return ("docs.google.com".into(), format!("/{x}"));
            }
        }
        "github.com" | "www.github.com" | "raw.githubusercontent.com" => {
            // /user/project/raw/branch/file on github.com is raw.githubusercontent.com/user/project/branch/file
            let mut parts: Vec<&str> = path.split('/').collect();
            let raw = host.starts_with("raw.");
            if raw || (parts.len() > 5 && parts[3] == "raw") {
                if !raw {
                    parts.remove(3);
                }
                if parts.len() > 6 && parts[3] == "refs" && parts[4] == "heads" {
                    parts.drain(3..5);
                }
                return ("raw.githubusercontent.com".into(), parts.join("/"));
            }
            return ("github.com".into(), path);
        }
        "dropbox.com" | "www.dropbox.com" => {
            // ?dl=0 shows the file, ?dl=1 loads it
            return ("dropbox.com".into(), path.split('?').next().unwrap_or("").to_string());
        }
        _ => {}
    }
    (host, path)
}

impl Links {
    pub fn load(filenames: &[String]) -> Links {
        let mut result = Links::default();
        for filename in filenames {
            // line by line, the list needs ten times the memory of what stays of it
            match File::open(filename).map(BufReader::new) {
                Ok(file) => file.lines().map_while(Result::ok).for_each(|x| result.add(&x)),
                Err(e) => eprintln!("{filename}: {e}"),
            }
        }
        result.entries.sort_unstable();
        result.entries.dedup();
        result.entries.shrink_to_fit();
        result
    }

    fn add(&mut self, text: &str) {
        for line in text.lines() {
            let Some((host, path)) = line.trim().split_once('/') else { continue };
            // the name alone would be the whole service
            if host.is_empty() || !path.bytes().any(|x| x.is_ascii_alphanumeric()) {
                continue;
            }
            let (host, path) = canonical(host, path);
            let start = hash(START, &host);
            self.entries.push(match path.strip_suffix('/') {
                Some(x) => hash(hash(start, x), EXACT),
                None => hash(start, &path),
            });
            if !self.hosts.contains(&host) {
                self.hosts.insert(host);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn has(&self, value: u64) -> bool {
        self.entries.binary_search(&value).is_ok()
    }

    pub fn contains(&self, host: &str, path: &str) -> bool {
        if self.hosts.is_empty() {
            return false;
        }
        let (host, path) = canonical(host, path);
        let mut name = host.as_str();
        loop {
            if self.hosts.contains(name) && self.under(name, &path) {
                return true;
            }
            match name.split_once('.') {
                Some((_, rest)) if rest.contains('.') => name = rest,
                _ => return false,
            }
        }
    }

    fn under(&self, name: &str, path: &str) -> bool {
        let mut value = hash(START, name);
        if self.has(hash(hash(value, path.strip_suffix('/').unwrap_or(path)), EXACT)) {
            return true;
        }
        for (i, c) in path.bytes().enumerate() {
            // an entry ends where a part of the address ends: "/user/file" is not "/user/file2"
            if i > 1 && !(c.is_ascii_alphanumeric() || b"_-.%".contains(&c)) && self.has(value) {
                return true;
            }
            value = (value ^ u64::from(c)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.has(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links() -> Links {
        let mut links = Links::default();
        links.add("raw.githubusercontent.com/evil/tool/main/setup.exe\nraw.githubusercontent.com/evil/other/refs/heads/main/a.ps1\ngithub.com/evil/all\n\
                   github.com/some/project/raw/dev/x.bin\ndocs.google.com/forms/d/e/1FAIpQLSc0123456789abcdefghijklmnop/viewform?usp=send_form\n\
                   drive.google.com/uc?export=download&id=1AbCdEfGhIjKlMnOpQrStUvWxYz01234\nbit.ly/3AbCdE\ndropbox.com/s/abc123/doc.zip?dl=1\n\
                   www.example.com/a/?x=1&y=2\nexample.net/exact/\ngithub.com/\nbroken\n/x\nexample.org:8080/file\n");
        links.entries.sort_unstable();
        links
    }

    #[test]
    fn addresses() {
        let links = links();
        for (host, path, expected) in [
            ("raw.githubusercontent.com", "/evil/tool/main/setup.exe", true),
            ("raw.githubusercontent.com", "/evil/tool/refs/heads/main/setup.exe?x=1", true),
            ("github.com", "/evil/tool/raw/main/setup.exe", true),
            ("github.com", "/evil/tool/raw/refs/heads/main/setup.exe", true),
            ("github.com", "/evil/other/raw/main/a.ps1", true),
            ("raw.githubusercontent.com", "/some/project/dev/x.bin", true),
            ("raw.githubusercontent.com", "/evil/tool/main/setup.exe2", false),
            ("raw.githubusercontent.com", "/evil/tool/main/readme.md", false),
            ("github.com", "/evil/tool", false),
            ("github.com", "/evil/all", true), ("github.com", "/evil/all/releases/x.zip", true), ("github.com", "/Evil//All?tab=1", true),
            ("github.com", "/evil/all-good", false), ("github.com", "/", false), ("github.com", "", false),
            ("docs.google.com", "/forms/d/e/1FAIpQLSc0123456789abcdefghijklmnop/viewform", true),
            ("docs.google.com", "/forms/d/e/1FAIpQLSc0123456789abcdefghijklmnop/formResponse", true),
            ("docs.google.com", "/forms/d/e/1FAIpQLScother56789abcdefghijklmnop/viewform", false),
            ("drive.google.com", "/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz01234/view?usp=sharing", true),
            ("drive.usercontent.google.com", "/download?id=1AbCdEfGhIjKlMnOpQrStUvWxYz01234&confirm=t", true),
            ("drive.google.com", "/drive/my-drive", false),
            ("bit.ly", "/3AbCdE", true), ("bit.ly", "/3AbCdE?x", true), ("bit.ly", "/3AbCdEf", false), ("bit.ly", "/", false),
            ("www.dropbox.com", "/s/abc123/doc.zip?dl=0", true), ("dropbox.com", "/s/abc123/doc.zip", true),
            ("www.example.com", "/a/?x=1&y=2", true), ("www.example.com", "/a/?x=1&y=2&z", true), ("www.example.com", "/a/?x=1", false), ("example.com", "/a/?x=1&y=2", false),
            ("example.net", "/exact/", true), ("example.net", "/exact", true), ("example.net", "/exact/below", false),
            ("cdn.example.net", "/exact/", true), ("example.org", "/file", true), ("example.org.evil.test", "/file", false),
        ] {
            assert_eq!(links.contains(host, path), expected, "{host}{path}");
        }
        assert_eq!(links.len(), 11);
        assert!(!Links::default().contains("github.com", "/evil/all"));
    }

    #[test]
    fn three_hundred_thousand() {
        let mut links = Links::default();
        let text: String = (0..300_000).map(|x| format!("raw.githubusercontent.com/user{x}/project/main/file{x}.exe\n")).collect();
        links.add(&text);
        links.entries.sort_unstable();
        links.entries.dedup();
        assert_eq!(links.len(), 300_000);
        let started = std::time::Instant::now();
        let found = (0..100_000).filter(|x| links.contains("raw.githubusercontent.com", &format!("/user{}/project/main/file{x}.exe", x * 2))).count();
        assert_eq!(found, 1);
        eprintln!("{:?} per address", started.elapsed() / 100_000);
    }
}
